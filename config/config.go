// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database Database `json:"database"`
	SkillDir string   `json:"skill_dir"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// KeyDir is the directory that holds the server's key material: jwt.key and
// secret.key. ARTEX_JWT_KEY_DIR names it (the Docker image points it at the
// /app/keys volume); otherwise it is BaseDir(). Never the browsable data dir,
// which the workspace file API can read.
func KeyDir() string {
	dir := strings.TrimSpace(os.Getenv("ARTEX_JWT_KEY_DIR"))
	if dir == "" {
		dir = BaseDir()
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing file yields a zero Config (so
// callers fall back to defaults). A file that exists but cannot be read or parsed
// is an error: ignoring it would run with defaults the operator did not choose.
func Load() (Config, error) {
	var c Config
	path := Path()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("read config file %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("parse config file %s: %w", path, err)
	}
	return c, nil
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() (string, error) {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else {
		c, err := Load()
		if err != nil {
			return "", err
		}
		if v := strings.TrimSpace(c.SkillDir); v != "" {
			d = v
		} else {
			d = filepath.Join(BaseDir(), "skills")
		}
	}
	_ = os.MkdirAll(d, 0o755)
	return d, nil
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN
//	  >  env ARTEX_PG_HOST / ARTEX_PG_PORT / ARTEX_PG_USER / ARTEX_PG_PASSWORD /
//	     ARTEX_PG_DBNAME / ARTEX_PG_SSLMODE
//	  >  config file (database.dsn, or assembled from fields)
//
// The component variables are how Docker Compose passes a password that contains
// URL-special characters: the password stays a raw environment value, and
// buildDSN percent-encodes it. An explicit ARTEX_PG_DSN is returned unchanged,
// so a value assembled by something else is not rewritten.
//
// There is NO built-in fallback: when no source supplies a database config, it
// returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "environment variable ARTEX_PG_DSN", nil
	}
	if d, ok, err := postgresDSNFromEnv(); ok || err != nil {
		return d, "environment variables ARTEX_PG_HOST/USER/PASSWORD/DBNAME", err
	}
	c, err := Load()
	if err != nil {
		return "", "", err
	}
	db := c.Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "config file " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "config file " + Path() + " (database fields)", nil
	}
	return "", "", fmt.Errorf("no database config found: ARTEX_PG_DSN is not set, ARTEX_PG_HOST/USER/PASSWORD/DBNAME are not set, and config file %s provides no database (dsn or host/user/dbname). Create the config file or set the environment variable and retry", Path())
}

// postgresDSNFromEnv assembles a URL from the component environment variables.
// ok is false when none of them is set. The password is not trimmed: a space is
// a legal character and is exactly the case docker-compose used to break.
func postgresDSNFromEnv() (dsn string, ok bool, err error) {
	host := strings.TrimSpace(os.Getenv("ARTEX_PG_HOST"))
	user := strings.TrimSpace(os.Getenv("ARTEX_PG_USER"))
	password := os.Getenv("ARTEX_PG_PASSWORD")
	dbname := strings.TrimSpace(os.Getenv("ARTEX_PG_DBNAME"))
	portStr := strings.TrimSpace(os.Getenv("ARTEX_PG_PORT"))
	ssl := strings.TrimSpace(os.Getenv("ARTEX_PG_SSLMODE"))
	if host == "" && user == "" && password == "" && dbname == "" && portStr == "" && ssl == "" {
		return "", false, nil
	}
	port := 0
	if portStr != "" {
		n, convErr := strconv.Atoi(portStr)
		if convErr != nil || n <= 0 || n > 65535 {
			return "", true, fmt.Errorf("ARTEX_PG_PORT %q is not a TCP port", portStr)
		}
		port = n
	}
	return Database{
		Host: host, Port: port, User: user, Password: password, DBName: dbname, SSLMode: ssl,
	}.buildDSN(), true, nil
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	// A bare IPv6 address needs brackets in a URL authority; JoinHostPort adds
	// them, so drop any the operator already typed.
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

var libpqPassword = regexp.MustCompile(`(?i)\b((?:ssl|pg)?password|passwd|auth)\s*=\s*`)

// hasNonASCII reports whether s holds a byte outside ASCII.
func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// isDSNSecretParam reports whether a URL query or fragment parameter carries a
// secret.
func isDSNSecretParam(key string) bool {
	if hasNonASCII(key) {
		// Unicode case folding can change the byte length of a word (U+017F
		// folds to "s", the Kelvin sign K to "k"), so the length switch below
		// cannot decide on the raw spelling.
		key = strings.ToLower(key)
	}
	switch len(key) {
	case 4:
		return strings.EqualFold(key, "auth")
	case 5:
		return strings.EqualFold(key, "token")
	case 6:
		return strings.EqualFold(key, "apikey") || strings.EqualFold(key, "secret") || strings.EqualFold(key, "passwd")
	case 7:
		return strings.EqualFold(key, "api_key") || strings.EqualFold(key, "api-key")
	case 8:
		return strings.EqualFold(key, "password") || strings.EqualFold(key, "id_token")
	case 10:
		return strings.EqualFold(key, "auth_token") || strings.EqualFold(key, "auth-token") || strings.EqualFold(key, "pgpassword")
	case 11:
		return strings.EqualFold(key, "sslpassword")
	case 12:
		return strings.EqualFold(key, "access_token") || strings.EqualFold(key, "access-token")
	case 13:
		return strings.EqualFold(key, "refresh_token") || strings.EqualFold(key, "client_secret") || strings.EqualFold(key, "client-secret")
	default:
		return false
	}
}

// redactKeywordPasswords consumes escaped characters as part of the password,
// including escaped whitespace and quotes. An unterminated quoted value consumes
// the rest of the input: malformed configuration must not reveal its secret.
// The keyword is echoed back lowercased so the log still says which secret it
// was (password, sslpassword, pgpassword, passwd or auth).
func redactKeywordPasswords(dsn string) string {
	var out strings.Builder
	for {
		loc := libpqPassword.FindStringSubmatchIndex(dsn)
		if loc == nil {
			out.WriteString(dsn)
			return out.String()
		}
		out.WriteString(dsn[:loc[0]])
		out.WriteString(strings.ToLower(dsn[loc[2]:loc[3]]) + "=****")
		i := loc[1]
		var quote byte
		if i < len(dsn) && (dsn[i] == '\'' || dsn[i] == '"') {
			quote = dsn[i]
			i++
		}
		for i < len(dsn) {
			c := dsn[i]
			if c == '\\' {
				i++
				if i < len(dsn) {
					i++
				}
				continue
			}
			if quote != 0 {
				i++
				if c == quote {
					break
				}
			} else {
				if strings.ContainsRune(" \t\r\n\v\f", rune(c)) {
					break
				}
				i++
			}
		}
		dsn = dsn[i:]
	}
}

// hasSplitUserinfoPassword reports whether a raw '@' landed outside the
// userinfo, in Path, RawQuery or Fragment, where url.Parse puts it when a
// password contains an unencoded '#', '/' or '?'. Any such '@' fails closed: a
// split password cannot be told apart from a harmless '@' in a query value.
func hasSplitUserinfoPassword(u *url.URL) bool {
	return strings.IndexByte(u.Fragment, '@') >= 0 ||
		strings.IndexByte(u.Path, '@') >= 0 ||
		strings.IndexByte(u.RawQuery, '@') >= 0
}

// redactParams masks the values of the secret parameters of an escaped
// k=v&k=v list, with & or ; as the separator and the original separators kept.
// A key that does not decode is taken as a secret.
func redactParams(raw string) string {
	var out strings.Builder
	out.Grow(len(raw))
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i < len(raw) && raw[i] != '&' && raw[i] != ';' {
			continue
		}
		p := raw[start:i]
		key, _, _ := strings.Cut(p, "=")
		if k, err := url.QueryUnescape(key); err != nil || isDSNSecretParam(k) {
			out.WriteString(key + "=****")
		} else {
			out.WriteString(p)
		}
		if i < len(raw) {
			out.WriteByte(raw[i])
		}
		start = i + 1
	}
	return out.String()
}

// Redact is a log-safe view of a PostgreSQL DSN, or of another URL. It masks
// URL userinfo passwords, a userinfo without a password (a token in the user
// part cannot be told apart from a user name), secret query and fragment
// values (`password`, `sslpassword`, `token`, `api_key`, `access_token`,
// etc.), and libpq `password=` and `sslpassword=` keywords and their
// `pgpassword`, `passwd` and `auth` spellings, in any letter case.
// Unrecognised input still runs the userinfo and keyword masks so a parse
// failure cannot print the secret.
func Redact(dsn string) string {
	if dsn == "" {
		return dsn
	}
	if u, err := url.Parse(dsn); err == nil && u.Scheme != "" {
		if u.Opaque != "" {
			return u.Scheme + ":[redacted]"
		}
		if hasSplitUserinfoPassword(u) {
			return u.Scheme + "://[redacted]"
		}
		if u.User != nil {
			if _, hasPw := u.User.Password(); hasPw {
				u.User = url.UserPassword(u.User.Username(), "****")
			} else if u.User.Username() != "" {
				u.User = url.User("****")
			}
		}
		fragment := u.EscapedFragment()
		u.Fragment, u.RawFragment = "", ""
		if u.RawQuery != "" {
			q, qerr := url.ParseQuery(u.RawQuery)
			if qerr != nil {
				return u.Scheme + "://[redacted]"
			}
			masked := false
			for k := range q {
				if isDSNSecretParam(k) {
					q[k] = []string{"****"}
					masked = true
				}
			}
			if masked {
				u.RawQuery = q.Encode()
			}
		}
		if fragment != "" {
			return u.String() + "#" + redactParams(fragment)
		}
		return u.String()
	}
	// A URL whose password has an unencoded # / ? or % does not parse; its
	// password still runs from the first : after the scheme to the last @. A
	// userinfo without a colon is masked whole.
	if i := strings.Index(dsn, "://"); i >= 0 {
		if at := strings.LastIndex(dsn, "@"); at > i {
			if c := strings.Index(dsn[i+3:at], ":"); c >= 0 {
				dsn = dsn[:i+3+c+1] + "****" + dsn[at:]
			} else if !strings.ContainsAny(dsn[i+3:at], "/?#") {
				dsn = dsn[:i+3] + "****" + dsn[at:]
			}
		}
	}
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		// Fail closed: a malformed URL (e.g. raw '%' in password or bad port) may
		// carry user:pass@ that keyword=value redaction will not match.
		return "postgres://[redacted]"
	}
	return redactKeywordPasswords(dsn)
}

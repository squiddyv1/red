package server

import (
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// shellToken is one lexical unit produced by splitShellSegments.
// hasVar is true when an unescaped shell expansion ($var, ${var}, $(...), `...`)
// appeared outside single quotes.
type shellToken struct {
	val    string
	hasVar bool
}

// probeKey splits a Bash command string into compound segments (&&, ||, ;, |,
// newlines) and returns one canonical probe key per recon segment. Non-recon
// commands, non-GET curl/wget calls, and recon segments whose kept target or
// flags contain shell variables ($p, $u, ...) produce no key.
func probeKey(cmd string) []string {
	segments := splitShellSegments(cmd)
	var keys []string
	for _, seg := range segments {
		if k := keySegment(seg); k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

// splitShellSegments lexes cmd into shell command segments, stripping output/input
// redirections (>, >>, 2>, &>, <, 2>&1, etc.) while preserving single- and
// double-quote boundaries and tracking shell variable expansions.
func splitShellSegments(cmd string) [][]shellToken {
	var (
		segs     [][]shellToken
		seg      []shellToken
		word     strings.Builder
		wordVar  bool
		hasWord  bool
		skipWord bool // next word is a redirection target
	)
	flushWord := func() (appended bool) {
		if hasWord {
			if skipWord {
				skipWord = false
			} else {
				seg = append(seg, shellToken{val: word.String(), hasVar: wordVar})
				appended = true
			}
			word.Reset()
			hasWord = false
			wordVar = false
		}
		return appended
	}
	endSeg := func() {
		flushWord()
		if len(seg) > 0 {
			segs = append(segs, seg)
			seg = nil
		}
		skipWord = false
	}
	n := len(cmd)
	for i := 0; i < n; {
		switch c := cmd[i]; c {
		case ' ', '\t', '\r':
			flushWord()
			i++
		case '\n':
			endSeg()
			i++
		case '\'':
			hasWord = true
			i++
			for i < n && cmd[i] != '\'' {
				word.WriteByte(cmd[i])
				i++
			}
			i++
		case '"':
			hasWord = true
			i++
			for i < n && cmd[i] != '"' {
				switch cmd[i] {
				case '\\':
					if i+1 < n {
						switch cmd[i+1] {
						case '"', '\\', '$', '`':
							word.WriteByte(cmd[i+1])
						case '\n': // line continuation
						default:
							word.WriteByte(cmd[i])
							word.WriteByte(cmd[i+1])
						}
						i += 2
					} else {
						i++
					}
				case '$':
					markVar(cmd, i, &wordVar)
					word.WriteByte(cmd[i])
					i++
				case '`':
					wordVar = true
					word.WriteByte(cmd[i])
					i++
				default:
					word.WriteByte(cmd[i])
					i++
				}
			}
			i++
		case '\\':
			hasWord = true
			if i+1 < n {
				if cmd[i+1] != '\n' {
					word.WriteByte(cmd[i+1])
				}
				i += 2
			} else {
				i++
			}
		case '$':
			hasWord = true
			markVar(cmd, i, &wordVar)
			word.WriteByte(c)
			i++
		case '`':
			hasWord = true
			wordVar = true
			word.WriteByte(c)
			i++
		case '#':
			if !hasWord {
				for i < n && cmd[i] != '\n' {
					i++
				}
			} else {
				word.WriteByte(c)
				i++
			}
		case ';', '(', ')':
			endSeg()
			i++
		case '|':
			endSeg()
			i++
			if i < n && (cmd[i] == '|' || cmd[i] == '&') {
				i++
			}
		case '&':
			switch {
			case i+1 < n && cmd[i+1] == '&':
				endSeg()
				i += 2
			case i+1 < n && cmd[i+1] == '>':
				i += 2
				if i < n && cmd[i] == '>' {
					i++
				}
				flushWord()
				skipWord = true
			default:
				endSeg()
				i++
			}
		case '>', '<':
			appended := flushWord()
			if appended && isFDDigit(seg[len(seg)-1].val) {
				seg = seg[:len(seg)-1]
			}
			if c == '>' && i+1 < n && cmd[i+1] == '&' {
				if i+2 < n && cmd[i+2] >= '0' && cmd[i+2] <= '9' { // 2>&1, >&2
					i += 3
					continue
				}
				i += 2
				skipWord = true
				continue
			}
			i++
			if c == '>' {
				if i < n && (cmd[i] == '>' || cmd[i] == '|') {
					i++
				}
			} else {
				for i < n && cmd[i] == '<' {
					i++
				}
			}
			skipWord = true
		default:
			hasWord = true
			word.WriteByte(c)
			i++
		}
	}
	endSeg()
	return segs
}

func isFDDigit(s string) bool { return s == "0" || s == "1" || s == "2" }

func isVarStart(b byte) bool {
	return b == '{' || b == '(' || b == '@' || b == '*' || b == '?' || b == '#' || b == '!' ||
		b == '-' || b == '$' || b == '_' ||
		(b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// markVar records an unescaped shell expansion ($var, ${var}, $(...), $1...)
// outside single quotes.
func markVar(cmd string, i int, hasVar *bool) {
	if i+1 < len(cmd) && isVarStart(cmd[i+1]) {
		*hasVar = true
	}
}

// unwrapCommandPrefixes strips shell keywords (do, then, else, {, !, time,
// command, exec), leading KEY=VAL env assignments, env, and timeout wrappers.
func unwrapCommandPrefixes(tokens []shellToken) []shellToken {
	for len(tokens) > 0 {
		head := tokens[0].val
		switch head {
		case "do", "done", "then", "else", "elif", "fi", "{", "}", "!", "time", "command", "exec":
			tokens = tokens[1:]
			continue
		case "env":
			tokens = tokens[1:]
			for len(tokens) > 0 {
				v := tokens[0].val
				if v == "-i" || v == "--ignore-environment" || isEnvAssignment(v) {
					tokens = tokens[1:]
					continue
				}
				break
			}
			continue
		case "timeout":
			tokens = unwrapTimeout(tokens[1:])
			continue
		}
		if isEnvAssignment(head) {
			tokens = tokens[1:]
			continue
		}
		break
	}
	return tokens
}

func isEnvAssignment(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || (i > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func unwrapTimeout(tokens []shellToken) []shellToken {
	i := 0
	for i < len(tokens) {
		v := tokens[i].val
		if v == "--" {
			i++
			break
		}
		if !strings.HasPrefix(v, "-") {
			break
		}
		if v == "-k" || v == "--kill-after" || v == "-s" || v == "--signal" {
			i += 2
			continue
		}
		i++
	}
	if i < len(tokens) {
		// Skip the duration argument (e.g. "20", "20s", "1m").
		i++
	}
	if i >= len(tokens) {
		return nil
	}
	return tokens[i:]
}

// probeSpec is the small per-tool policy the keyer needs. Everything not named
// here is handled uniformly: a token is either a flag (kept) or a target
// (sorted), and the key is the tool name plus the sorted flags and targets.
type probeSpec struct {
	name          string
	nonGET        bool            // curl/wget: only GET/HEAD probes are keyed
	bundle        bool            // curl/wget bundle single-dash shorts (-sSL)
	headFlag      bool            // curl -I/--head means HEAD
	portFlag      bool            // nmap/masscan -p/--ports
	shortMTimeout bool            // -m takes a timeout value
	shortTTimeout bool            // -T takes a timeout value (wget)
	shortTUpload  bool            // -T is an upload, so not a GET (curl)
	shortOValue   bool            // -O takes an output file (wget); curl -O takes none
	shortSValue   bool            // -s takes a meaningful value (nuclei severity...)
	targetFlags   map[string]bool // flag whose value is a target; the flag is dropped
}

var probeSpecs = map[string]probeSpec{
	"curl": {
		name: "curl", nonGET: true, bundle: true, headFlag: true,
		shortMTimeout: true, shortTUpload: true,
		targetFlags: map[string]bool{"--url": true},
	},
	"wget": {
		name: "wget", nonGET: true, bundle: true,
		shortTTimeout: true, shortOValue: true,
		targetFlags: map[string]bool{"--url": true},
	},
	"nmap":    {name: "nmap", portFlag: true},
	"masscan": {name: "masscan", portFlag: true},
	"ffuf": {
		name:        "ffuf",
		targetFlags: map[string]bool{"-u": true, "--url": true},
	},
	"gobuster": {
		name:        "gobuster",
		targetFlags: map[string]bool{"-u": true, "--url": true, "-d": true, "--domain": true},
	},
	"feroxbuster": {
		name: "feroxbuster", shortSValue: true,
		targetFlags: map[string]bool{"-u": true, "--url": true},
	},
	"dirsearch": {
		name:        "dirsearch",
		targetFlags: map[string]bool{"-u": true, "--url": true},
	},
	"nuclei": {
		name: "nuclei", shortSValue: true,
		targetFlags: map[string]bool{"-u": true, "-target": true, "--target": true},
	},
	"httpx": {
		name:        "httpx",
		targetFlags: map[string]bool{"-u": true, "-target": true, "--target": true},
	},
	"subfinder": {
		name: "subfinder", shortSValue: true,
		targetFlags: map[string]bool{"-d": true, "-domain": true, "--domain": true},
	},
	"whatweb":          {name: "whatweb"},
	"wafw00f":          {name: "wafw00f"},
	"sslscan":          {name: "sslscan"},
	"testssl":          {name: "testssl"},
	"openssl s_client": {name: "openssl s_client", targetFlags: map[string]bool{"-connect": true}},
}

// probeValueFlags are flags that take an argument and stay in the key as
// flag=value. Unknown flags are boolean; their value (if any) lands in the
// sorted target set, which is still deterministic for two identical commands.
var probeValueFlags = map[string]bool{
	"-H": true, "--header": true, "--headers": true,
	"-A": true, "--user-agent": true, "--useragent": true,
	"-e": true, "--referer": true, "--extensions": true,
	"-b": true, "--cookie": true, "--cookies": true,
	"-c": true, "--cookie-jar": true,
	"-u": true, "--user": true, "--password": true, "--http-user": true, "--http-password": true,
	"-x": true, "--proxy": true, "--http-proxy": true,
	"-w": true, "--wordlist": true, "--wordlists": true, "--wait": true,
	"-t": true, "--threads": true, "--tries": true, "--top-ports": true,
	"-r": true, "--resolvers": true, "--resolver": true, "--range": true, "--max-redirs": true,
	"-a": true, "--aggression": true,
	"-i": true, "--input-file": true, "--include-status": true,
	"-f": true, "--format": true,
	"-p": true,
	"-m": true, "--http-method": true, "--methods": true,
	"-s": true, "--severity": true, "-severity": true, "--tags": true, "-tags": true,
	"-etags": true, "-es": true, "-exclude-severity": true,
	"-l": true, "--list": true, "--url-list": true, "--urls": true,
	"-dL": true, "-iL": true, "-oD": true,
	"--rate": true, "-rate": true, "--rate-limit": true, "-rl": true, "--min-rate": true, "--max-rate": true,
	"--script": true, "--script-args": true, "--exclude": true, "--excludefile": true, "--proxies": true,
	"--cipher": true, "--ciphersuites": true, "--servername": true, "--starttls": true, "--sni-name": true,
	"--status-codes": true, "--filter-status": true,
	"--depth":       true,
	"--source-port": true, "--interface": true, "--scan-delay": true, "--max-scan-delay": true,
	"--ttl": true, "--data-length": true, "--mtu": true,
}

var probeSilenceFlags = map[string]bool{
	"-S": true, "-v": true, "-vv": true, "-vvv": true, "-q": true,
	"-silent": true, "--silent": true, "--quiet": true, "-nv": true, "--no-verbose": true,
}

var probeTimeoutFlags = map[string]bool{
	"--max-time": true, "--connect-timeout": true, "--timeout": true, "--host-timeout": true,
	"--read-timeout": true, "--dns-timeout": true, "--openssl-timeout": true,
}

func keySegment(tokens []shellToken) string {
	tokens = unwrapCommandPrefixes(tokens)
	if len(tokens) == 0 {
		return ""
	}

	tool := filepath.Base(tokens[0].val)
	args := tokens[1:]
	if tool == "openssl" {
		if len(args) == 0 || args[0].val != "s_client" {
			return ""
		}
		tool = "openssl s_client"
		args = args[1:]
	}
	if tool == "testssl.sh" {
		tool = "testssl"
	}
	spec, ok := probeSpecs[tool]
	if !ok {
		return ""
	}
	if spec.bundle {
		args = expandBundles(args, spec)
	}

	var targets, flags []string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		v := tok.val
		if endOfFlags {
			if tok.hasVar || v == "" {
				return ""
			}
			targets = append(targets, normalizeTarget(v))
			continue
		}
		if v == "--" {
			endOfFlags = true
			continue
		}
		if v == "-" || v == "" {
			continue
		}
		if !strings.HasPrefix(v, "-") {
			if tok.hasVar {
				return ""
			}
			targets = append(targets, normalizeTarget(v))
			continue
		}

		name, eqVal, hasEq := strings.Cut(v, "=")

		if spec.nonGET {
			if probePostFlag(tool, name) {
				return ""
			}
			if name == "-X" || name == "--request" || name == "--method" {
				method := eqVal
				if !hasEq {
					if i+1 >= len(args) || args[i+1].hasVar {
						return ""
					}
					method = args[i+1].val
					i++
				}
				switch strings.ToUpper(method) {
				case "GET":
				case "HEAD":
					flags = append(flags, "-X=HEAD")
				default:
					return ""
				}
				continue
			}
			if spec.headFlag && (name == "-I" || name == "--head") {
				flags = append(flags, "-X=HEAD")
				continue
			}
		}

		if takesValue, ok := probeOutputFlag(name, spec); ok {
			if takesValue && !hasEq {
				i++
			}
			continue
		}
		if takesValue, ok := probeTimeoutFlag(name, spec); ok {
			if takesValue && !hasEq {
				i++
			}
			continue
		}
		if name == "-s" && !spec.shortSValue || probeSilenceFlags[name] {
			continue
		}
		if spec.portFlag {
			if name == "-p" || name == "--ports" {
				port := eqVal
				if !hasEq {
					if i+1 >= len(args) || args[i+1].hasVar {
						return ""
					}
					port = args[i+1].val
					i++
				}
				flags = append(flags, normalizePortFlag(port))
				continue
			}
			if strings.HasPrefix(name, "-p") && len(name) > 2 {
				flags = append(flags, normalizePortFlag(name[2:]))
				continue
			}
		}
		if spec.targetFlags[name] {
			val := eqVal
			if !hasEq {
				if i+1 >= len(args) || args[i+1].hasVar {
					return ""
				}
				val = args[i+1].val
				i++
			}
			targets = append(targets, normalizeTarget(val))
			continue
		}
		if probeValueFlags[name] {
			if hasEq {
				if tok.hasVar {
					return ""
				}
				flags = append(flags, formatFlagValue(name, eqVal))
				continue
			}
			if i+1 >= len(args) {
				flags = append(flags, name)
				continue
			}
			if tok.hasVar || args[i+1].hasVar {
				return ""
			}
			flags = append(flags, formatFlagValue(name, args[i+1].val))
			i++
			continue
		}

		if tok.hasVar {
			return ""
		}
		if hasEq {
			flags = append(flags, formatFlagValue(name, eqVal))
		} else {
			flags = append(flags, name)
		}
	}

	if len(targets) == 0 {
		return ""
	}
	slices.Sort(flags)
	flags = slices.Compact(flags)
	slices.Sort(targets)
	targets = slices.Compact(targets)

	parts := make([]string, 0, 1+len(flags)+len(targets))
	parts = append(parts, spec.name)
	parts = append(parts, flags...)
	parts = append(parts, targets...)
	return strings.Join(parts, " ")
}

// probePostFlag reports request/body/upload flags that make a curl or wget
// invocation something other than a GET/HEAD probe.
func probePostFlag(tool, name string) bool {
	if strings.HasPrefix(name, "--data") || strings.HasPrefix(name, "--post-") ||
		strings.HasPrefix(name, "--body-") || name == "--json" {
		return true
	}
	if tool == "curl" {
		switch name {
		case "-d", "-F", "--form", "--form-string", "-T", "--upload-file":
			return true
		}
	}
	return false
}

// probeOutputFlag reports output-file flags, which are stripped together with
// their argument. --output* covers the long forms; -oN/-oX/-oG/-oA, -D and the
// export flags cover the tool-specific short forms.
func probeOutputFlag(name string, spec probeSpec) (takesValue, ok bool) {
	switch {
	case name == "-o", name == "--output", name == "-D", name == "--dump-header":
		return true, true
	case strings.HasPrefix(name, "--output"):
		return true, true
	case len(name) > 2 && strings.HasPrefix(name, "-o"):
		return true, true
	case len(name) > 2 && strings.HasPrefix(name, "-D"):
		return true, true
	case name == "-O":
		return spec.shortOValue, true
	}
	switch name {
	case "-je", "-jsonl-export", "-me", "-markdown-export", "--xml", "--logfile",
		"--jsonfile", "--csvfile", "--htmlfile", "--log-brief", "--log-verbose", "--log-json", "--log-xml":
		return true, true
	}
	return false, false
}

func probeTimeoutFlag(name string, spec probeSpec) (takesValue, ok bool) {
	if probeTimeoutFlags[name] {
		return true, true
	}
	switch name {
	case "-m":
		return spec.shortMTimeout, spec.shortMTimeout
	case "-T":
		return spec.shortTTimeout, spec.shortTTimeout
	}
	return false, false
}

// expandBundles splits bundled single-dash flags for curl/wget (-sSL becomes
// -s -S -L; -sDa.txt becomes -s -D a.txt; -XPOST becomes -X POST).
func expandBundles(args []shellToken, spec probeSpec) []shellToken {
	out := make([]shellToken, 0, len(args))
	endOfFlags := false
	for _, tok := range args {
		v := tok.val
		if endOfFlags || !strings.HasPrefix(v, "-") || strings.HasPrefix(v, "--") || len(v) <= 2 || strings.Contains(v, "=") {
			if v == "--" {
				endOfFlags = true
			}
			out = append(out, tok)
			continue
		}
		for i := 1; i < len(v); i++ {
			out = append(out, shellToken{val: "-" + v[i:i+1], hasVar: tok.hasVar})
			if bundleTakesArg(v[i], spec) {
				if i+1 < len(v) {
					out = append(out, shellToken{val: v[i+1:], hasVar: tok.hasVar})
				}
				break
			}
		}
	}
	return out
}

func bundleTakesArg(c byte, spec probeSpec) bool {
	if c == 'O' {
		return spec.shortOValue
	}
	switch c {
	case 'd', 'F', 'T', 'm', 'o', 'D', 'H', 'A', 'b', 'c', 'e', 'u', 'x', 'w', 'r', 'E', 'K', 'X', 't', 'U', 'P':
		return true
	}
	return false
}

func normalizePortFlag(portSpec string) string {
	if portSpec == "" {
		return "-p="
	}
	if portSpec == "-" {
		return "-p-"
	}
	if strings.Contains(portSpec, ",") {
		parts := strings.Split(portSpec, ",")
		slices.Sort(parts)
		portSpec = strings.Join(parts, ",")
	}
	return "-p=" + portSpec
}

func formatFlagValue(flagName, val string) string {
	if strings.ContainsAny(val, " \t\n") {
		return flagName + "=" + strconv.Quote(val)
	}
	return flagName + "=" + val
}

func normalizeTarget(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
			u.Scheme = strings.ToLower(u.Scheme)
			host := strings.ToLower(u.Host)
			switch u.Scheme {
			case "https":
				host = strings.TrimSuffix(host, ":443")
			case "http":
				host = strings.TrimSuffix(host, ":80")
			}
			u.Host = host
			if u.Path == "" {
				u.Path = "/"
			}
			return u.String()
		}
	}
	return strings.ToLower(raw)
}

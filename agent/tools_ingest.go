package agent

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Shared rules for the deterministic scanners. A scanner writes output that the
// target and third parties shape, so the ingesters read only typed fields,
// validate them, and keep every free-text value inside one quoted fact detail.
// Only the validated host, URL and port ever reach insert_assets.
const (
	// ingestNotableMax caps the notable items a tool returns per type.
	ingestNotableMax = 20
	// ingestMaxItems caps the assets and facts one scanner file may yield.
	ingestMaxItems = 50000
	// ingestMaxLineBytes caps one JSONL line, its newline included. A longer
	// line is dropped and counted, never buffered whole.
	ingestMaxLineBytes = 64 << 10
)

var (
	ingestTokenRe = regexp.MustCompile(`^[A-Za-z0-9_.>-]{1,128}$`)
	ingestHostRe  = regexp.MustCompile(`^[a-z0-9_.-]{1,253}$`)
)

// ingestToken accepts a short identifier (a template id, a bbot event type or
// module) and returns "" for anything else.
func ingestToken(s string) string {
	if ingestTokenRe.MatchString(s) {
		return s
	}
	return ""
}

// ingestHost returns h as a lower-case IP or hostname, "" when it is neither.
func ingestHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if ingestHostRe.MatchString(h) {
		return h
	}
	return ""
}

// ingestURL returns raw re-serialized without its userinfo, and its host, when
// it is an http(s) URL with a valid host; "" otherwise. Credentials never
// reach an asset, a note or a fact.
func ingestURL(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	h := ingestHost(u.Hostname())
	if h == "" {
		return "", ""
	}
	u.User = nil
	return u.String(), h
}

// ingestHostOf reads a host from a URL, a host:port or a bare host.
func ingestHostOf(s string) string {
	if _, h := ingestURL(s); h != "" {
		return h
	}
	if h, _, err := net.SplitHostPort(strings.TrimSpace(s)); err == nil {
		return ingestHost(h)
	}
	return ingestHost(s)
}

// stripUserinfo removes the userinfo (user:pass@) from raw, a URL or a bare
// host[:port] as a scanner prints it, and keeps every other byte. It is for
// the raw values kept in a fact detail: unlike ingestURL it never rejects, and
// a value with no userinfo, or a path with no authority, is returned unchanged.
func stripUserinfo(raw string) string {
	start := 0 // the authority follows "scheme://" or "//"; a bare value is all authority
	if i := strings.Index(raw, "//"); i == 0 || i > 0 && raw[i-1] == ':' && !strings.ContainsAny(raw[:i-1], "/?#@") {
		start = i + 2
	} else if strings.ContainsAny(raw, "/?#") {
		return raw
	}
	auth := raw[start:]
	if j := strings.IndexAny(auth, "/?#"); j >= 0 {
		auth = auth[:j]
	}
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		return raw[:start] + raw[start+at+1:]
	}
	return raw
}

// readJSONLines calls fn with each non-blank line of r and returns the number
// of lines skipped for exceeding ingestMaxLineBytes. fn must not keep the
// line: its buffer is reused by the next read.
func readJSONLines(r io.Reader, fn func(line []byte)) (int, error) {
	oversized := 0
	br := bufio.NewReaderSize(r, ingestMaxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) { // drop the rest of the line
				_, err = br.ReadSlice('\n')
			}
			oversized++
			line = nil
		}
		if len(bytes.TrimSpace(line)) > 0 {
			fn(line)
		}
		if errors.Is(err, io.EOF) {
			return oversized, nil
		}
		if err != nil {
			return oversized, err
		}
	}
}

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// csrfRequest builds a request to http://example.com (the httptest default
// host) with the given headers. A "Cookie" value is the artex_token cookie.
func csrfRequest(method, path, body string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range headers {
		if k == "Cookie" {
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: v})
			continue
		}
		r.Header.Set(k, v)
	}
	return r
}

// The browser attaches the artex_token cookie on its own, to requests a
// foreign page makes as well, so the cookie is never a session: whatever the
// method or origin, a request with only the cookie is refused. A bearer token
// is put there by the caller and is the only session. requireAuth is
// exercised directly, without a database.
func TestCookieIsNeverASession(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(204)
	}))
	for _, tc := range []struct {
		name    string
		method  string
		path    string
		headers map[string]string
		want    int
	}{
		{"cookie, matching Origin", "POST", "/api/mcp", map[string]string{"Cookie": tok, "Origin": "http://example.com"}, 401},
		{"cookie, Sec-Fetch-Site same-origin", "POST", "/api/mcp", map[string]string{"Cookie": tok, "Sec-Fetch-Site": "same-origin"}, 401},
		{"cookie, foreign Origin", "POST", "/api/mcp", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 401},
		{"cookie, neither header, DELETE", "DELETE", "/api/mcp", map[string]string{"Cookie": tok}, 401},
		{"cookie, foreign Origin, GET", "GET", "/api/mcp", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 401},
		{"cookie, neither header, GET", "GET", "/api/mcp", map[string]string{"Cookie": tok}, 401},
		{"cookie, neither header, HEAD", "HEAD", "/api/mcp", map[string]string{"Cookie": tok}, 401},
		{"cookie and query token", "POST", "/api/mcp?token=" + tok, map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 401},
		{"query token alone", "GET", "/api/mcp?token=" + tok, nil, 401},
		{"bearer, foreign Origin", "POST", "/api/mcp", map[string]string{"Authorization": "Bearer " + tok, "Origin": "https://evil.example"}, 204},
		{"bearer, neither header", "DELETE", "/api/mcp", map[string]string{"Authorization": "Bearer " + tok}, 204},
		{"bearer, GET", "GET", "/api/mcp", map[string]string{"Authorization": "Bearer " + tok}, 204},
		{"bearer and cookie, foreign Origin", "DELETE", "/api/mcp", map[string]string{"Authorization": "Bearer " + tok, "Cookie": tok, "Origin": "https://evil.example"}, 204},
		// A bad bearer token does not fall back to the cookie.
		{"bad bearer and cookie", "POST", "/api/mcp", map[string]string{"Authorization": "Bearer nope", "Cookie": tok, "Origin": "http://example.com"}, 401},
		{"no token", "POST", "/api/mcp", map[string]string{"Origin": "http://example.com"}, 401},
	} {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest(tc.method, tc.path, "", tc.headers))
		if rec.Code != tc.want || reached != (tc.want == 204) {
			t.Errorf("%s: status=%d handler reached=%v, want %d", tc.name, rec.Code, reached, tc.want)
		}
	}
	// The handlers that validate the session themselves (event streams,
	// change-password, approver) read it through extractToken too.
	r := csrfRequest("GET", "/api/logs/stream", "", map[string]string{"Cookie": tok})
	if got := extractToken(r); got != "" {
		t.Errorf("extractToken took the session from the cookie: %q", got)
	}
	r = csrfRequest("GET", "/api/logs/stream", "", map[string]string{"Cookie": tok, "Authorization": "Bearer " + tok})
	if got := extractToken(r); got != tok {
		t.Errorf("extractToken ignored the bearer token")
	}
	r = csrfRequest("GET", "/api/logs/stream?token="+tok, "", nil)
	if got := extractToken(r); got != "" {
		t.Errorf("extractToken took the session from the query: %q", got)
	}
}

// The same rule through the real mux: a foreign page must not reach a handler
// with the operator's cookie, and a query token authenticates nothing.
// Requests that carry the bearer token still pass.
func TestCookieCSRFThroughRealMux(t *testing.T) {
	s := &Server{m: &Manager{}, ctx: context.Background(), jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	// /api/workspace/mkdir answers 400 "invalid path" for an empty path before
	// it touches any store, so 400 means the handler ran and 401 means the
	// request carried no acceptable session.
	for _, tc := range []struct {
		name    string
		path    string
		headers map[string]string
		want    int
	}{
		{"same-origin cookie", "/api/workspace/mkdir", map[string]string{"Cookie": tok, "Origin": "http://example.com", "Content-Type": "application/json"}, 401},
		// What a foreign page can send without a preflight: a text/plain body.
		{"cross-origin cookie", "/api/workspace/mkdir", map[string]string{"Cookie": tok, "Origin": "https://evil.example", "Content-Type": "text/plain"}, 401},
		{"other-port cookie", "/api/workspace/mkdir", map[string]string{"Cookie": tok, "Origin": "http://example.com:3000", "Sec-Fetch-Site": "same-site"}, 401},
		{"no-headers cookie", "/api/workspace/mkdir", map[string]string{"Cookie": tok}, 401},
		{"query token", "/api/workspace/mkdir?token=" + tok, map[string]string{"Content-Type": "application/json"}, 401},
		{"bearer-cross-origin", "/api/workspace/mkdir", map[string]string{"Authorization": "Bearer " + tok, "Origin": "https://evil.example"}, 400},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest("POST", tc.path, `{"path":""}`, tc.headers))
		if rec.Code != tc.want {
			t.Errorf("%s: status=%d want %d (body %s)", tc.name, rec.Code, tc.want, strings.TrimSpace(rec.Body.String()))
		}
	}

	// Reads with the cookie alone are refused too: the log page and the event
	// streams send the bearer token.
	for _, path := range []string{"/api/mcp", "/api/logs/stream", "/api/exploration/activity/stream?task=1"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest("GET", path, "", map[string]string{"Cookie": tok}))
		if rec.Code != 401 {
			t.Errorf("GET %s with the cookie: status=%d, want 401", path, rec.Code)
		}
	}
}

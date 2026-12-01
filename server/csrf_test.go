package server

import (
	"context"
	"crypto/tls"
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

// A session that arrives as the artex_token cookie is sent by the browser on
// its own, so a state-changing request that carries it must come from the
// console's own origin. requireAuth is exercised directly, without a database.
func TestCookieStateChangeNeedsSameOrigin(t *testing.T) {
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
	// The request host is example.com over plain HTTP, so its origin is
	// http://example.com (port 80).
	for _, tc := range []struct {
		name    string
		method  string
		headers map[string]string
		want    int
	}{
		{"cookie, matching Origin", "POST", map[string]string{"Cookie": tok, "Origin": "http://example.com"}, 204},
		{"cookie, matching Origin with the default port written out", "POST", map[string]string{"Cookie": tok, "Origin": "http://EXAMPLE.com:80"}, 204},
		{"cookie, Sec-Fetch-Site same-origin, no Origin", "POST", map[string]string{"Cookie": tok, "Sec-Fetch-Site": "same-origin"}, 204},
		// A proxy that terminates TLS or rewrites Host changes what Origin is
		// compared with; the browser's own same-origin statement still passes.
		{"cookie, Origin differs, Sec-Fetch-Site same-origin", "POST", map[string]string{"Cookie": tok, "Origin": "https://console.example.org", "Sec-Fetch-Site": "same-origin"}, 204},
		{"cookie, foreign Origin", "POST", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 403},
		{"cookie, foreign Origin, Sec-Fetch-Site cross-site", "POST", map[string]string{"Cookie": tok, "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}, 403},
		{"cookie, same site on another port", "POST", map[string]string{"Cookie": tok, "Origin": "http://example.com:3000", "Sec-Fetch-Site": "same-site"}, 403},
		{"cookie, same host over another scheme", "POST", map[string]string{"Cookie": tok, "Origin": "https://example.com"}, 403},
		{"cookie, sibling subdomain", "POST", map[string]string{"Cookie": tok, "Origin": "http://a.example.com", "Sec-Fetch-Site": "same-site"}, 403},
		{"cookie, host that only starts with the request host", "POST", map[string]string{"Cookie": tok, "Origin": "http://example.com.evil.example"}, 403},
		{"cookie, opaque Origin", "POST", map[string]string{"Cookie": tok, "Origin": "null"}, 403},
		{"cookie, neither header", "POST", map[string]string{"Cookie": tok}, 403},
		{"cookie, Sec-Fetch-Site none", "POST", map[string]string{"Cookie": tok, "Sec-Fetch-Site": "none"}, 403},
		{"cookie, foreign Origin, PUT", "PUT", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 403},
		{"cookie, foreign Origin, PATCH", "PATCH", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 403},
		{"cookie, foreign Origin, DELETE", "DELETE", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 403},
		{"cookie, neither header, DELETE", "DELETE", map[string]string{"Cookie": tok}, 403},
		// Reads are not state changes.
		{"cookie, foreign Origin, GET", "GET", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 204},
		{"cookie, neither header, GET", "GET", map[string]string{"Cookie": tok}, 204},
		{"cookie, neither header, HEAD", "HEAD", map[string]string{"Cookie": tok}, 204},
		// A bearer token is not sent by the browser on its own.
		{"bearer, foreign Origin", "POST", map[string]string{"Authorization": "Bearer " + tok, "Origin": "https://evil.example"}, 204},
		{"bearer, neither header", "POST", map[string]string{"Authorization": "Bearer " + tok}, 204},
		{"bearer and cookie, foreign Origin", "DELETE", map[string]string{"Authorization": "Bearer " + tok, "Cookie": tok, "Origin": "https://evil.example"}, 204},
		// A bad bearer token does not fall back to the cookie.
		{"bad bearer and cookie, matching Origin", "POST", map[string]string{"Authorization": "Bearer nope", "Cookie": tok, "Origin": "http://example.com"}, 401},
		{"no token", "POST", map[string]string{"Origin": "http://example.com"}, 401},
	} {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest(tc.method, "/api/mcp", "", tc.headers))
		if rec.Code != tc.want || reached != (tc.want == 204) {
			t.Errorf("%s: status=%d handler reached=%v, want %d", tc.name, rec.Code, reached, tc.want)
		}
	}

	// The token in the query string is a credential the caller holds, like the
	// bearer token; with the cookie also present the cookie is the one used.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/mcp?token="+tok, "", map[string]string{"Origin": "https://evil.example"}))
	if rec.Code != 204 {
		t.Errorf("query token, foreign Origin: status=%d, want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/mcp?token="+tok, "", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}))
	if rec.Code != 403 {
		t.Errorf("query token and cookie, foreign Origin: status=%d, want 403", rec.Code)
	}

	// Over TLS on a non-default port the origin is https://host:port.
	for origin, want := range map[string]int{
		"https://console.test:8443": 204,
		"http://console.test:8443":  403,
		"https://console.test":      403,
		"https://console.test:8444": 403,
	} {
		r := csrfRequest("POST", "https://console.test:8443/api/mcp", "", map[string]string{"Cookie": tok, "Origin": origin})
		r.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("TLS request, Origin %s: status=%d, want %d", origin, rec.Code, want)
		}
	}
	// An IPv6 literal host.
	r := csrfRequest("POST", "http://[::1]:8787/api/mcp", "", map[string]string{"Cookie": tok, "Origin": "http://[::1]:8787"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 204 {
		t.Errorf("IPv6 host, matching Origin: status=%d, want 204", rec.Code)
	}
}

// The same rule through the real mux: a foreign page must not reach a
// state-changing handler with the operator's cookie. Requests that carry the
// bearer token, and reads, still pass.
func TestCookieCSRFThroughRealMux(t *testing.T) {
	s := &Server{m: &Manager{}, ctx: context.Background(), jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	// /api/workspace/mkdir answers 400 "invalid path" for an empty path before
	// it touches any store, so 400 means the handler ran and 403 means the
	// cross-origin check stopped it.
	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"same-origin", map[string]string{"Cookie": tok, "Origin": "http://example.com", "Content-Type": "application/json"}, 400},
		// What a foreign page can send without a preflight: a text/plain body.
		{"cross-origin", map[string]string{"Cookie": tok, "Origin": "https://evil.example", "Content-Type": "text/plain"}, 403},
		{"other-port", map[string]string{"Cookie": tok, "Origin": "http://example.com:3000", "Sec-Fetch-Site": "same-site"}, 403},
		{"no-headers", map[string]string{"Cookie": tok}, 403},
		{"bearer-cross-origin", map[string]string{"Authorization": "Bearer " + tok, "Origin": "https://evil.example"}, 400},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest("POST", "/api/workspace/mkdir", `{"path":""}`, tc.headers))
		if rec.Code != tc.want {
			t.Errorf("%s: status=%d want %d (body %s)", tc.name, rec.Code, tc.want, strings.TrimSpace(rec.Body.String()))
		}
	}

	// Reads with the cookie alone still work (the log page and the event
	// streams send nothing else); /api/health is the one read that is seeded
	// without a store.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("GET", "/api/health", "", map[string]string{"Cookie": tok}))
	if rec.Code != 200 {
		t.Errorf("GET /api/health with the cookie: status=%d, want 200", rec.Code)
	}
}

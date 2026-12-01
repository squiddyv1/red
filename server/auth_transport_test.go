package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A session token in a URL ends up in browser history, proxy logs and Referer
// headers, so no route may accept one, including the long-lived event streams.
func TestSessionTokenNeverAuthenticatesFromURL(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{
		"/api/tasks",
		"/api/logs/stream",
		"/api/exploration/activity/stream?task=1",
		"/api/side-questions/1/events",
		"/api/workspace/download?path=report.md",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(method+path, func(t *testing.T) {
				r := httptest.NewRequest(method, path, nil)
				q := r.URL.Query()
				q.Set("token", token)
				r.URL.RawQuery = q.Encode()
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("query credential accepted: %d", w.Code)
				}

				r.Header.Set("Authorization", "Bearer "+token)
				w = httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusNoContent {
					t.Fatalf("header credential refused: %d", w.Code)
				}
			})
		}
	}
}

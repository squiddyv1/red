package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestSSEPingRevokesSessionWithinOneInterval pins the streaming auth contract:
// a stream verifies its token at connect, keeps going through keep-alives while
// the token is valid, and closes within one ping interval after the password
// version changes (which invalidates the old token).
func TestSSEPingRevokesSessionWithinOneInterval(t *testing.T) {
	oldPing := ssePingInterval
	ssePingInterval = 50 * time.Millisecond
	defer func() { ssePingInterval = oldPing }()

	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key}
	s.pwdState.Store(pwdReady)
	tok, err := signJWTVersion(key, 0)
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(http.HandlerFunc(s.streamLogs))
	defer ts.Close()
	req, err := http.NewRequest(http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status=%d, want 200", resp.StatusCode)
	}

	closed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		close(closed)
	}()

	// Valid session: several ping ticks must not close the stream.
	select {
	case <-closed:
		t.Fatal("stream closed while the token was still valid")
	case <-time.After(5 * ssePingInterval):
	}

	// A password change bumps the version; the next ping must end the stream.
	s.pwdVersion.Store(1)
	select {
	case <-closed:
	case <-time.After(10 * ssePingInterval):
		t.Fatal("stream still open after the token was revoked")
	}
}

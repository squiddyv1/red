package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
)

// captureLog collects what the standard logger writes while fn runs.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prev); log.SetFlags(flags) }()
	fn()
	return buf.String()
}

// The start decision, branch by branch. Where isolation can be built (Linux, root,
// drop on) a failure is fatal unless the operator opted out; elsewhere it degrades
// with one line so development and non-root deployments stay usable.
func TestEnforceIsolation(t *testing.T) {
	cause := errors.New("Bash runs as uid 0, not the executor uid 10001")
	root := ExecPrivilege{Enabled: true, UID: 10001, GID: 10001} // drop on: the server is root
	off := ExecPrivilege{}                                       // not root, or -exec-uid=-1
	const banner = "AGENT ISOLATION IS DEGRADED"

	var (
		st  IsolationStatus
		err error
	)

	// A failed self-test where isolation is required stops the start.
	out := captureLog(t, func() { st, err = EnforceIsolation("linux", root, cause, false) })
	if err == nil || !strings.Contains(err.Error(), cause.Error()) || !strings.Contains(err.Error(), AllowUnisolatedEnv+"=1") {
		t.Fatalf("linux drop=on: err = %v, want a fatal error naming the cause and %s=1", err, AllowUnisolatedEnv)
	}
	if st.Mode != "" || strings.Contains(out, banner) {
		t.Fatalf("linux drop=on: status %+v, unexpected banner in\n%s", st, out)
	}

	// Where isolation cannot be built, it degrades with one line and no banner.
	for _, c := range []struct {
		goos string
		p    ExecPrivilege
	}{{"linux", off}, {"darwin", off}, {"windows", off}, {"darwin", root}} {
		out := captureLog(t, func() { st, err = EnforceIsolation(c.goos, c.p, cause, false) })
		if err != nil || st.Mode != IsolationDegraded || st.Reason != cause.Error() {
			t.Fatalf("%s drop=%v: status %+v err %v, want degraded", c.goos, c.p.Enabled, st, err)
		}
		if strings.Contains(out, banner) {
			t.Errorf("%s drop=%v: a degraded start without an explicit opt-out must not print the banner:\n%s", c.goos, c.p.Enabled, out)
		}
		if !strings.Contains(out, "degraded") {
			t.Errorf("%s drop=%v: no degraded log line:\n%s", c.goos, c.p.Enabled, out)
		}
	}

	// Explicit opt-out (ARTEX_ALLOW_UNISOLATED=1): starts degraded with a loud warning banner.
	for _, c := range []struct {
		goos string
		p    ExecPrivilege
	}{{"linux", root}, {"linux", off}, {"darwin", off}} {
		out := captureLog(t, func() { st, err = EnforceIsolation(c.goos, c.p, cause, true) })
		if err != nil || st.Mode != IsolationDegraded || st.Reason != cause.Error() {
			t.Fatalf("%s drop=%v with opt-out: status %+v err %v, want degraded", c.goos, c.p.Enabled, st, err)
		}
		for _, want := range []string{banner, AllowUnisolatedEnv + "=1", "DEVELOPMENT ONLY", cause.Error(), "keys", "database"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s drop=%v opt-out banner lacks %q:\n%s", c.goos, c.p.Enabled, want, out)
			}
		}
	}

	// A passing self-test starts isolated, opt-out or not, without a banner.
	for _, allow := range []bool{false, true} {
		out = captureLog(t, func() { st, err = EnforceIsolation("linux", root, nil, allow) })
		if err != nil || st.Mode != IsolationIsolated || !strings.Contains(out, "self-test passed") || strings.Contains(out, banner) {
			t.Fatalf("passing self-test (allow %v): status %+v err=%v\n%s", allow, st, err, out)
		}
	}
}

// GET /api/health reports the isolation status to a signed-in caller only: the web
// UI shows the degraded banner from it.
func TestHealthReportsIsolation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key}
	WithIsolationStatus(IsolationStatus{Mode: IsolationDegraded, Reason: "the server is not root"})(s)

	w := httptest.NewRecorder()
	s.health(w, httptest.NewRequest("GET", "/api/health", nil))
	if got := strings.TrimSpace(w.Body.String()); got != `{"ok":true}` {
		t.Fatalf("no token: %s, want no isolation status", got)
	}

	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w = httptest.NewRecorder()
	s.health(w, r)
	var body struct {
		Isolation *IsolationStatus `json:"isolation"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Isolation == nil ||
		body.Isolation.Mode != IsolationDegraded || body.Isolation.Reason != "the server is not root" {
		t.Fatalf("signed in: %s, want the degraded status", w.Body.String())
	}
}

// With the drop disabled (the server is not root, -exec-uid=-1, or no credentials
// on this platform) the self-test reports isolation as unavailable.
func TestIsolationSelfTestUnavailableWithoutDrop(t *testing.T) {
	if err := IsolationSelfTest(ExecPrivilege{}, IsolationTargets{}); err == nil {
		t.Fatal("a disabled drop must fail the self-test")
	}
}

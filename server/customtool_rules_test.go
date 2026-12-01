package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// GHSA-m27c: the panel's test endpoint dispatches outside the agent hook. A rule
// that stops a worker's command, script or request must stop the test too, and
// the decision must be written to the intercept audit.
func TestCustomToolTestEndpointAppliesRules(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	do := func(body string) (int, map[string]any) {
		r := httptest.NewRequest("POST", "/api/tools/custom/test", bytes.NewReader([]byte(body)))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	marker := fmt.Sprintf("panel-test-marker-%d", time.Now().UnixNano())
	rule, err := m.pg.CreateInterceptRule("test-endpoint deny", "tool_input", "string", marker, "deny",
		"the test endpoint is forbidden", 50, true, true, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.DeleteInterceptRule(rule.ID)
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE tool_name='test' AND tool_input->>'command' LIKE '%` + marker + `%'`)
	})
	m.interceptor.Invalidate()

	calls := []struct{ name, kind, exec string }{
		{"command", "command", `{"command":"echo ` + marker + `"}`},
		{"script", "script", `{"code":"print('` + marker + `')"}`},
		{"http", "http", `{"url":"http://127.0.0.1:1/` + marker + `"}`},
	}
	for _, c := range calls {
		code, out := do(fmt.Sprintf(`{"kind":%q,"exec":%s}`, c.kind, c.exec))
		if code != 200 || out["is_error"] != true || !strings.Contains(fmt.Sprint(out["output"]), "the test endpoint is forbidden") {
			t.Errorf("%s: %d %v, want the rule's refusal", c.name, code, out)
		}
	}

	// The deny is an audit entry, keyed to the rendered command the endpoint
	// refused.
	var status, source, reason string
	err = m.pg.QueryRow(`
SELECT status, decision_source, reason FROM intercept_pending
WHERE tool_name='test' AND tool_input->>'command' = $1`, "echo "+marker).Scan(&status, &source, &reason)
	if err != nil {
		t.Fatalf("the denied test call left no audit row: %v", err)
	}
	if status != "denied" || source != "rule" || reason != "the test endpoint is forbidden" {
		t.Errorf("audit row = %q/%q/%q, want denied/rule/the rule message", status, source, reason)
	}

	// A call no rule matches still runs: the endpoint is not blocked wholesale.
	code, out := do(`{"kind":"command","exec":{"command":"echo allowed-marker"}}`)
	if code != 200 || out["is_error"] != false || !strings.Contains(fmt.Sprint(out["output"]), "allowed-marker") {
		t.Fatalf("allowed call: %d %v", code, out)
	}
}

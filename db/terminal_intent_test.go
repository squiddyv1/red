package db

import (
	"strings"
	"testing"
)

// TestTerminalIntentStatesAgree keeps terminalIntentStatesSQL (the SQL predicate
// used by the inherited-history reads) and inheritedIntentTerminal (the Go-side
// check used by intent transitions) on the same state set. A divergence would
// either leak a live source task's trace downstream or hide finished history.
func TestTerminalIntentStatesAgree(t *testing.T) {
	sqlSet := map[string]bool{}
	for _, raw := range strings.Split(terminalIntentStatesSQL, ",") {
		st := strings.Trim(raw, "'")
		if st == "" || st == raw {
			t.Fatalf("terminalIntentStatesSQL entry %q is not a quoted state: %s", raw, terminalIntentStatesSQL)
		}
		sqlSet[st] = true
	}
	if len(sqlSet) != 4 {
		t.Fatalf("terminalIntentStatesSQL lists %d distinct states, want 4: %s", len(sqlSet), terminalIntentStatesSQL)
	}

	states := []string{
		"", "open", "running", "done", "blocked", "exhausted", "stopped",
		"deleted", "confirmed", "active", "superseded", "queued",
	}
	for _, st := range states {
		if got, want := sqlSet[st], inheritedIntentTerminal(st); got != want {
			t.Errorf("state %q: SQL list says terminal=%v, inheritedIntentTerminal says %v", st, got, want)
		}
	}
}

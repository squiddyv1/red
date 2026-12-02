package db

import (
	"encoding/json"
	"testing"
)

// appendWorkerUser records an ask_operator-style worker user turn on an intent.
func appendWorkerUser(t *testing.T, st *ExplorationStore, iid int64, text string, meta map[string]any) {
	t.Helper()
	node := iid
	a := Activity{NodeID: &node, Worker: "worker", Kind: "user", Summary: text}
	if meta != nil {
		raw, err := json.Marshal(meta)
		if err != nil {
			t.Fatal(err)
		}
		a.Metadata = raw
	}
	if _, err := st.AppendActivity(a); err != nil {
		t.Fatal(err)
	}
}

func pausedIntent(t *testing.T, st *ExplorationStore, summary string) int64 {
	t.Helper()
	iid, err := st.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetIntentState(iid, "paused"); err != nil {
		t.Fatal(err)
	}
	return iid
}

func intentState(t *testing.T, st *ExplorationStore, iid int64) string {
	t.Helper()
	n, err := st.GetNode(iid)
	if err != nil || n == nil {
		t.Fatalf("get intent %d: node=%v err=%v", iid, n, err)
	}
	return n.State
}

// ReopenIntentsAwaitingScope reopens only paused intents whose newest worker
// operator-input turn asked for Task Scope, and only when the fresh policy
// permits every recorded host.
func TestReopenIntentsAwaitingScope(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("scope resume", "reopen intents waiting on Task Scope")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	st := d.Exploration(expID)

	approved := pausedIntent(t, st, "waiting on approved host")
	appendWorkerUser(t, st, approved, "OPERATOR INPUT REQUESTED: approve", map[string]any{
		"awaiting": "task_scope", "hosts": []string{"approved.test"},
	})
	// The pause reason must not outlive the reopen.
	if _, err := st.db.Exec(`UPDATE exploration_nodes SET pause_reason=$2 WHERE id=$1`, approved, "approve approved.test"); err != nil {
		t.Fatal(err)
	}
	different := pausedIntent(t, st, "waiting on another host")
	appendWorkerUser(t, st, different, "OPERATOR INPUT REQUESTED: approve", map[string]any{
		"awaiting": "task_scope", "hosts": []string{"other.test"},
	})
	captcha := pausedIntent(t, st, "captcha after scope ask")
	appendWorkerUser(t, st, captcha, "OPERATOR INPUT REQUESTED: approve", map[string]any{
		"awaiting": "task_scope", "hosts": []string{"approved.test"},
	})
	appendWorkerUser(t, st, captcha, "OPERATOR INPUT REQUESTED: solve the captcha", map[string]any{
		"awaiting": "operator",
	})
	manual := pausedIntent(t, st, "manually paused")
	appendWorkerUser(t, st, manual, "a normal operator question", nil)

	reopened, err := st.ReopenIntentsAwaitingScope(func(host string) bool {
		return host == "approved.test" || host == "sub.approved.test"
	})
	if err != nil {
		t.Fatal(err)
	}
	if reopened != 1 {
		t.Fatalf("reopened = %d, want 1", reopened)
	}
	if got := intentState(t, st, approved); got != "open" {
		t.Fatalf("approved intent state = %q, want open", got)
	}
	if n, err := st.GetNode(approved); err != nil || n == nil || n.PauseReason != "" {
		t.Fatalf("reopened intent kept pause_reason: node=%+v err=%v", n, err)
	}
	for id, want := range map[int64]string{different: "paused", captcha: "paused", manual: "paused"} {
		if got := intentState(t, st, id); got != want {
			t.Fatalf("intent %d state = %q, want %q", id, got, want)
		}
	}

	// A second pass is idempotent: nothing left to reopen.
	reopened, err = st.ReopenIntentsAwaitingScope(func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if reopened != 1 { // only the "different host" intent now qualifies
		t.Fatalf("second pass reopened = %d, want 1", reopened)
	}
	if got := intentState(t, st, different); got != "open" {
		t.Fatalf("different-host intent state = %q, want open after its host is permitted", got)
	}
}

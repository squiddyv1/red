package db

import (
	"testing"
)

// PauseIntent records why an intent paused; resuming it (manual resume and the
// scope reopen both go through CompareAndSetIntentState) clears the reason.
func TestPauseIntentRecordsReasonAndResumeClearsIt(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("intent pause reason", "record and clear pause_reason")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	st := d.Exploration(expID)

	iid, err := st.AddIntent(map[string]any{"summary": "needs egress"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := st.ClaimIntent(iid, "work#1"); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}

	const reason = "approve egress for 10.200.5.2"
	changed, err := st.PauseIntent(iid, reason)
	if err != nil || !changed {
		t.Fatalf("PauseIntent: changed=%v err=%v", changed, err)
	}
	node, err := st.GetNode(iid)
	if err != nil || node == nil {
		t.Fatalf("get node: node=%v err=%v", node, err)
	}
	if node.State != "paused" || node.PauseReason != reason {
		t.Fatalf("state=%q pause_reason=%q, want paused/%q", node.State, node.PauseReason, reason)
	}

	// A second pause of a non-running intent must not overwrite anything.
	if changed, err := st.PauseIntent(iid, "late"); err != nil || changed {
		t.Fatalf("second PauseIntent: changed=%v err=%v, want false/nil", changed, err)
	}

	// Manual resume: the reason belongs to the pause, not the intent.
	ok, err := st.CompareAndSetIntentState(iid, "paused", "open")
	if err != nil || !ok {
		t.Fatalf("resume: ok=%v err=%v", ok, err)
	}
	node, err = st.GetNode(iid)
	if err != nil || node == nil {
		t.Fatalf("get node: node=%v err=%v", node, err)
	}
	if node.State != "open" || node.PauseReason != "" {
		t.Fatalf("state=%q pause_reason=%q, want open/empty", node.State, node.PauseReason)
	}
}

package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// ask_operator requests the pause at the turn boundary instead of cancelling the
// run from inside the tool: the tool result stays a normal success and the
// per-run flag carries the reason settlement will persist.
func TestAskOperatorRequestsPauseAtTurnBoundary(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	st := g.m.pg.Exploration(task.ExpID)
	iid, err := st.AddIntent(map[string]any{"summary": "needs egress"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := st.ClaimIntent(iid, "work#1"); err != nil || !claimed {
		t.Fatalf("claim intent: claimed=%v err=%v", claimed, err)
	}

	pr := &agent.PauseRequest{}
	ctx := agent.WithPauseRequest(context.Background(), pr)
	ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID, ExplorationID: task.ExpID, IntentID: iid})
	ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: task.ID})

	res, err := g.s.toolAskOperator().Call(ctx, json.RawMessage(`{"question":"approve egress for blocked.example.test"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("ask_operator returned an error: %q", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "interrupted") {
		t.Fatalf("ask_operator result = %q, want a normal success", res.Flatten())
	}
	if !pr.Requested() {
		t.Fatal("ask_operator did not request the pause")
	}
	if got := pr.Reason(); got != "approve egress for blocked.example.test" {
		t.Fatalf("pause reason = %q, want the question", got)
	}
	// The run must still be alive (not cancelled from inside the tool), so the
	// harness can record the result normally.
	if got := nodeState(t, st, iid); got != "running" {
		t.Fatalf("intent state = %q, want running until settlement", got)
	}
}

// settleIntentPaused commits running→paused with the reason and logs it, so the
// paused card and the log both say why (not "The user paused this Worker intent").
func TestIntentPauseSettlementRecordsReason(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	st := g.m.pg.Exploration(task.ExpID)
	iid, err := st.AddIntent(map[string]any{"summary": "captcha"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := st.ClaimIntent(iid, "work#1"); err != nil || !claimed {
		t.Fatalf("claim intent: claimed=%v err=%v", claimed, err)
	}

	const reason = "what is the 6-digit code?"
	var settleErr error
	logged := captureLog(t, func() {
		settleErr = g.s.engine.settleIntentPaused(task, "work#1", iid, reason)
	})
	if settleErr != nil {
		t.Fatalf("settleIntentPaused: %v", settleErr)
	}
	node, err := st.GetNode(iid)
	if err != nil || node == nil {
		t.Fatalf("get node: node=%v err=%v", node, err)
	}
	if node.State != "paused" || node.PauseReason != reason {
		t.Fatalf("state=%q pause_reason=%q, want paused/%q", node.State, node.PauseReason, reason)
	}
	if !strings.Contains(logged, "paused: "+reason) {
		t.Fatalf("pause log = %q, want it to name the reason", logged)
	}
}

// A manual pause still cancels the run, and now records its reason on the work
// handle so the settlement persists it; a pause with no typed reason records the
// default instead of nothing.
func TestManualIntentPauseRecordsReason(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	st := g.m.pg.Exploration(task.ExpID)

	iid := claimRunningIntent(t, g, st, "wrong direction")
	if _, err := g.s.applyIntentControl(context.Background(), task, iid, "pause", "operator says stop", ""); err != nil {
		t.Fatalf("pause intent: %v", err)
	}
	reason := g.s.engine.workPauseReason(iid)
	if reason != "operator says stop" {
		t.Fatalf("work pause reason = %q, want the API reason", reason)
	}
	// The engine settles the state as the cancelled run unwinds; do the same write
	// here (the fake work handle never executes a worker) and check the result.
	if err := g.s.engine.settleIntentPaused(task, "work#1", iid, reason); err != nil {
		t.Fatalf("settleIntentPaused: %v", err)
	}
	node, err := st.GetNode(iid)
	if err != nil || node == nil {
		t.Fatalf("get node: node=%v err=%v", node, err)
	}
	if node.State != "paused" || node.PauseReason != "operator says stop" {
		t.Fatalf("state=%q pause_reason=%q, want paused/operator says stop", node.State, node.PauseReason)
	}

	// No typed reason → the default is recorded, never an empty pause_reason.
	def := claimRunningIntent(t, g, st, "paused from the UI")
	if _, err := g.s.applyIntentControl(context.Background(), task, def, "pause", "  ", ""); err != nil {
		t.Fatalf("pause intent without reason: %v", err)
	}
	if got := g.s.engine.workPauseReason(def); got != defaultIntentPauseReason {
		t.Fatalf("work pause reason = %q, want %q", got, defaultIntentPauseReason)
	}
}

// Once a tool requested the pause, the remaining tools of the turn are refused and
// the Stop hook ends the turn with a result naming the cause, not a user pause.
func TestSteerHooksPauseEndsTurn(t *testing.T) {
	pr := &agent.PauseRequest{}
	pr.Request("egress approval")
	h := steerHooks{
		drain:  func() (string, bool) { return "", false },
		nudges: &atomic.Int64{},
		limit:  defaultEmptyTurnNudges,
		label:  "work#1 · #7",
		pause:  pr,
	}
	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !blocked || !strings.Contains(msg, "Waiting for the operator") {
		t.Fatalf("PreToolUse block=%v msg=%q, want a pause refusal", blocked, msg)
	}

	prevent, blocking, summary := h.Stop(context.Background(), []llm.Message{})
	if !prevent || len(blocking) != 0 {
		t.Fatalf("Stop prevent=%v blocking=%v, want a hard end", prevent, blocking)
	}
	if !strings.Contains(summary, agent.AbortWorkAwaitingOperator.Short) {
		t.Fatalf("summary = %q, want the awaiting-operator cause", summary)
	}
	if strings.Contains(strings.ToLower(summary), "user paused") {
		t.Fatalf("summary = %q, must not blame the user", summary)
	}

	// A run without a pause request keeps the pre-existing hook behavior.
	plain := steerHooks{drain: func() (string, bool) { return "", false }, nudges: &atomic.Int64{}, limit: -1}
	if blocked, _, _ := plain.PreToolUse(context.Background(), "Bash", nil); blocked {
		t.Fatal("PreToolUse blocked without a pause request")
	}
	if prevent, _, _ := plain.Stop(context.Background(), []llm.Message{llm.UserText("hi")}); prevent {
		t.Fatal("Stop prevented without a pause request")
	}
}

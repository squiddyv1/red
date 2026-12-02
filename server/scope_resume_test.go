package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func enableSandboxRequired(t *testing.T, g *gateServer) {
	t.Helper()
	g.s.sandboxMode = sandbox.ModeRequired
	g.s.engine.SetSandbox(nil, sandbox.ModeRequired, t.TempDir())
}

// pausedScopeWaitingIntent creates a paused intent whose newest worker
// operator-input turn is an ask_operator wait (or a plain one when meta is nil).
func pausedScopeWaitingIntent(t *testing.T, st *db.ExplorationStore, summary string, meta map[string]any) int64 {
	t.Helper()
	iid, err := st.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetIntentState(iid, "paused"); err != nil {
		t.Fatal(err)
	}
	node := iid
	a := db.Activity{NodeID: &node, Worker: "worker", Kind: "user", Summary: "OPERATOR INPUT REQUESTED: " + summary}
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
	return iid
}

func nodeState(t *testing.T, st *db.ExplorationStore, id int64) string {
	t.Helper()
	n, err := st.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("get node %d: node=%v err=%v", id, n, err)
	}
	return n.State
}

// POST /scope reopens the paused intent waiting on that host and leaves a
// manual pause, a later captcha question, and an intent waiting on another host
// alone.
func TestTaskScopeAddReopensScopeWaitingIntents(t *testing.T) {
	g := newGateServer(t)
	enableSandboxRequired(t, g)
	task := g.newTask(t, db.TaskCreateOptions{})
	st := g.m.pg.Exploration(task.ExpID)

	waiting := pausedScopeWaitingIntent(t, st, "approve approved.test", map[string]any{
		"awaiting": "task_scope", "hosts": []string{"approved.test"},
	})
	different := pausedScopeWaitingIntent(t, st, "approve other.test", map[string]any{
		"awaiting": "task_scope", "hosts": []string{"other.test"},
	})
	captcha := pausedScopeWaitingIntent(t, st, "approve approved.test", map[string]any{
		"awaiting": "task_scope", "hosts": []string{"approved.test"},
	})
	// A later captcha question replaces the scope ask as the newest turn.
	if _, err := st.AppendActivity(db.Activity{NodeID: &captcha, Worker: "worker", Kind: "user",
		Summary: "OPERATOR INPUT REQUESTED: solve the captcha", Metadata: json.RawMessage(`{"awaiting":"operator"}`)}); err != nil {
		t.Fatal(err)
	}
	manual := pausedScopeWaitingIntent(t, st, "paused by the operator", nil)

	code, out := g.do(t, "POST", "/api/tasks/"+task.ID+"/scope",
		`{"kind":"subdomain","value":"approved.test","reason":"scope resume test"}`)
	if code != 200 {
		t.Fatalf("add scope: %d (%v)", code, out)
	}
	if got := nodeState(t, st, waiting); got != "open" {
		t.Fatalf("waiting intent state = %q, want open", got)
	}
	for id, want := range map[int64]string{different: "paused", captcha: "paused", manual: "paused"} {
		if got := nodeState(t, st, id); got != want {
			t.Fatalf("intent %d state = %q, want %q", id, got, want)
		}
	}

	acts, _, err := st.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if a.Worker == "system" && strings.Contains(a.Summary, "resumed 1 worker(s) waiting on egress approval") {
			found = true
		}
	}
	if !found {
		t.Fatal("no system activity announcing the resumed worker")
	}
}

// POST .../approve reopens a paused intent once the promoted row permits its host.
func TestTaskScopeApproveReopensScopeWaitingIntent(t *testing.T) {
	g := newGateServer(t)
	enableSandboxRequired(t, g)
	task := g.newTask(t, db.TaskCreateOptions{})
	st := g.m.pg.Exploration(task.ExpID)
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	as := g.m.Assets()
	if _, err := as.AddAgentScope(taskID, "subdomain", "second.test", "agent suggestion", "agent"); err != nil {
		t.Fatal(err)
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var scopeID int64
	for _, r := range rows {
		if r.Domain == "second.test" {
			scopeID = r.ID
		}
	}
	if scopeID == 0 {
		t.Fatal("agent scope row not found")
	}
	waiting := pausedScopeWaitingIntent(t, st, "approve second.test", map[string]any{
		"awaiting": "task_scope", "hosts": []string{"second.test"},
	})
	if got := nodeState(t, st, waiting); got != "paused" {
		t.Fatalf("intent state with only an agent row = %q, want paused", got)
	}

	code, out := g.do(t, "POST", "/api/tasks/"+task.ID+"/scope/"+strconv.FormatInt(scopeID, 10)+"/approve", "")
	if code != 200 {
		t.Fatalf("approve scope: %d (%v)", code, out)
	}
	if got := nodeState(t, st, waiting); got != "open" {
		t.Fatalf("waiting intent state after approve = %q, want open", got)
	}
}

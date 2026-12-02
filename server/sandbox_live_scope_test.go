package server

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// A run context's sandbox scope must be re-read from the DB, so approving a
// task_scope row while a worker is already running grants egress on its next
// command/WebFetch, and revoking the row takes it away again.
func TestWithTaskSandboxScopeReadsDBLive(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	e := NewEngine(g.m)
	e.SetSandbox(nil, sandbox.ModeRequired, t.TempDir())
	ctx := e.withTaskSandbox(context.Background(), task.ID)
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok {
		t.Fatal("withTaskSandbox did not attach run info")
	}
	if domains, _ := info.CurrentScope(); len(domains) != 0 {
		t.Fatalf("unscoped run starts with egress: %v", domains)
	}

	dom := "live-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".test"
	if _, err := g.m.Assets().AddOperatorScope(taskID, "subdomain", dom, "operator approval mid-run"); err != nil {
		t.Fatalf("AddOperatorScope: %v", err)
	}
	domains, _ := info.CurrentScope()
	if !scopeHas(domains, dom) {
		t.Fatalf("approval did not reach the running context: %v", domains)
	}

	rows, err := g.m.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	scopeID := int64(0)
	for _, r := range rows {
		if r.Domain == dom {
			scopeID = r.ID
		}
	}
	if scopeID == 0 {
		t.Fatalf("approved scope row %q not found", dom)
	}
	if ok, err := g.m.Assets().DeleteTaskScope(taskID, scopeID); err != nil || !ok {
		t.Fatalf("DeleteTaskScope: ok=%v err=%v", ok, err)
	}
	domains, _ = info.CurrentScope()
	if scopeHas(domains, dom) {
		t.Fatalf("revocation did not reach the running context: %v", domains)
	}
}

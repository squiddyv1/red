package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// findingTaskContext returns a tool ctx attributed to the task that owns the
// finding behind nodeID, i.e. the context a reporter run for that task carries.
func findingTaskContext(t *testing.T, s *Server, nodeID int64) context.Context {
	t.Helper()
	id, err := s.m.pg.FindingIDByNodeID(nodeID)
	if err != nil {
		t.Fatalf("resolve finding for node %d: %v", nodeID, err)
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("load finding %d: %v %+v", id, err, f)
	}
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: *f.TaskID})
}

// reportCall invokes update_finding_report with the given ctx, asserting only the
// transport (not the tool's IsError, which the caller decides).
func reportCall(t *testing.T, s *Server, ctx context.Context, nodeID int64, report, extra string) (string, bool) {
	t.Helper()
	in := fmt.Sprintf(`{"finding_id":%d,"report":%q%s}`, nodeID, report, extra)
	res, err := s.toolUpdateFindingReport().Call(ctx, json.RawMessage(in), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

// TestUpdateFindingReportScopedToOwningTask is the GHSA-ph8r regression: the
// node-id write path used to be task-agnostic, so any agent holding the tool
// could overwrite another task's report. The caller's task (RunInfo for task
// runs, SourceTasks for triggered chat runs) must own the finding; inherited
// findings stay read-only; an unknown caller fails closed.
func TestUpdateFindingReportScopedToOwningTask(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	stored, err := pg.GetFinding(f.FindingID)
	if err != nil || stored == nil || stored.TaskID == nil {
		t.Fatalf("load finding: %v %+v", err, stored)
	}
	ownerID := *stored.TaskID

	// The owning task may write its own finding.
	ownCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: ownerID})
	msg, isErr := reportCall(t, s, ownCtx, f.NodeID, "## owner report", "")
	if isErr {
		t.Fatalf("owner update refused: %q", msg)
	}
	if got, _ := pg.GetFinding(f.FindingID); got == nil || got.Report != "## owner report" {
		t.Fatalf("owner report not stored: %+v", got)
	}
	assertUntouched := func(when string) {
		t.Helper()
		got, err := pg.GetFinding(f.FindingID)
		if err != nil || got == nil {
			t.Fatalf("%s: load finding: %v", when, err)
		}
		if got.Report != "## owner report" {
			t.Fatalf("%s changed the report: %q", when, got.Report)
		}
	}

	// An unrelated task cannot overwrite the report.
	foreign, err := s.m.CreateTaskWithOptions("foreign scope", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	foreignID, _ := strconv.ParseInt(foreign.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(foreignID) })
	foreignCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: foreignID})
	msg, isErr = reportCall(t, s, foreignCtx, f.NodeID, "## foreign report", "")
	if !isErr || !strings.Contains(msg, "belongs to another task") {
		t.Fatalf("foreign task write not refused: err=%v %q", isErr, msg)
	}
	assertUntouched("foreign task write")

	// A task that inherited the finding reads it but cannot write it.
	child, err := s.m.CreateTaskWithOptions("inherited scope", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{ownerID}})
	if err != nil {
		t.Fatal(err)
	}
	childID, _ := strconv.ParseInt(child.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(childID) })
	childCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: childID})
	msg, isErr = reportCall(t, s, childCtx, f.NodeID, "## inherited report", "")
	if !isErr || !strings.Contains(msg, "read-only") {
		t.Fatalf("inherited write not refused: err=%v %q", isErr, msg)
	}
	assertUntouched("inherited task write")

	// With no task context at all (a manual chat), the write fails closed.
	msg, isErr = reportCall(t, s, context.Background(), f.NodeID, "## chat report", "")
	if !isErr || !strings.Contains(msg, "requires a task context") {
		t.Fatalf("unknown task write not refused: err=%v %q", isErr, msg)
	}
	assertUntouched("unknown task write")

	// A triggered chat run carries its source task as a server-owned ctx value,
	// so the reporter path is allowed for the owning task and refused for others.
	triggeredOwn := agent.WithSourceTasks(context.Background(), []int64{ownerID})
	if msg, isErr = reportCall(t, s, triggeredOwn, f.NodeID, "## triggered owner report", ""); isErr {
		t.Fatalf("triggered owner update refused: %q", msg)
	}
	triggeredForeign := agent.WithSourceTasks(context.Background(), []int64{foreignID})
	if msg, isErr = reportCall(t, s, triggeredForeign, f.NodeID, "## triggered foreign report", ""); !isErr || !strings.Contains(msg, "belongs to another task") {
		t.Fatalf("triggered foreign update not refused: err=%v %q", isErr, msg)
	}
	if got, _ := pg.GetFinding(f.FindingID); got == nil || got.Report != "## triggered owner report" {
		t.Fatalf("report after triggered owner write: %+v", got)
	}
}

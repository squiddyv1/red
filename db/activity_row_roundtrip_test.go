package db

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// TestActivityRowRoundTrip pins the shared activity row shape (finding D3). One
// fully populated row is written to the activity table and to
// conversation_activities, then read back through every path that shares the
// column list, scan list or insert:
//
//   - full rows (metadata + main_seg): ActivityList, ActivityPage
//   - summary rows: ActivityListForTerminalIntent, ActivityPageForTerminalIntent
//   - trace rows (summaries only): ActivityTrace*, ActivityTraceSearch*
//   - detail drill-down: ActivityByIDs, ActivityByIDsForTerminalIntents
//   - conversation rows: ConvActivityList, ConvActivityPage, ConvActivityDetail
//   - the findings audit insert: AddFindingFollowUpIntent
//
// A column added, dropped, reordered or shifted in one of those sites without
// the matching scan/insert change surfaces here as a wrong field (or an
// ambiguous-column / count error), instead of silently moving values between
// struct fields.
func TestActivityRowRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("activity roundtrip", "cover every activity read path")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	es := d.Exploration(expID)

	intentID, err := es.AddIntent(map[string]any{"summary": "roundtrip intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Terminal state is what the inherited read boundaries require.
	if err := es.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}

	inputTokens, outputTokens := 10, 20
	cacheRead, cacheWrite := 30, 40
	mainSeg := 4
	nodeID := intentID
	want := Activity{
		NodeID:           &nodeID,
		Worker:           "work#1",
		Kind:             "tool_use",
		Tool:             "read_file",
		ToolUseID:        "toolu_roundtrip",
		IsError:          true,
		Summary:          "roundtrip summary",
		Detail:           "roundtrip detail",
		Metadata:         json.RawMessage(`{"phase":"roundtrip","n":7}`),
		InputTokens:      &inputTokens,
		OutputTokens:     &outputTokens,
		CacheReadTokens:  &cacheRead,
		CacheWriteTokens: &cacheWrite,
		MainSeg:          &mainSeg,
	}
	id, err := es.AppendActivity(want)
	if err != nil {
		t.Fatal(err)
	}

	// assertFields compares only the fields named in the map.
	assertFields := func(t *testing.T, got Activity) {
		t.Helper()
		if got.ID != id {
			t.Fatalf("id = %d, want %d", got.ID, id)
		}
		if got.NodeID == nil || *got.NodeID != intentID {
			t.Fatalf("node_id = %v, want %d", got.NodeID, intentID)
		}
		if got.Worker != want.Worker || got.Kind != want.Kind || got.Tool != want.Tool {
			t.Fatalf("worker/kind/tool = %q/%q/%q, want %q/%q/%q", got.Worker, got.Kind, got.Tool, want.Worker, want.Kind, want.Tool)
		}
		if got.ToolUseID != want.ToolUseID || got.IsError != want.IsError || got.Summary != want.Summary {
			t.Fatalf("tool_use_id/is_error/summary = %q/%v/%q, want %q/%v/%q", got.ToolUseID, got.IsError, got.Summary, want.ToolUseID, want.IsError, want.Summary)
		}
		if got.CreatedAt.IsZero() {
			t.Fatal("created_at is zero")
		}
		if got.InputTokens == nil || *got.InputTokens != inputTokens ||
			got.OutputTokens == nil || *got.OutputTokens != outputTokens ||
			got.CacheReadTokens == nil || *got.CacheReadTokens != cacheRead ||
			got.CacheWriteTokens == nil || *got.CacheWriteTokens != cacheWrite {
			t.Fatalf("token fields = %v/%v/%v/%v", got.InputTokens, got.OutputTokens, got.CacheReadTokens, got.CacheWriteTokens)
		}
	}
	assertDetail := func(t *testing.T, got Activity) {
		t.Helper()
		if got.Detail != want.Detail {
			t.Fatalf("detail = %q, want %q", got.Detail, want.Detail)
		}
	}
	assertMetadata := func(t *testing.T, got Activity) {
		t.Helper()
		var gotMeta, wantMeta any
		if err := json.Unmarshal(got.Metadata, &gotMeta); err != nil {
			t.Fatalf("metadata %q is not JSON: %v", got.Metadata, err)
		}
		if err := json.Unmarshal(want.Metadata, &wantMeta); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(gotMeta, wantMeta) {
			t.Fatalf("metadata = %s, want %s", got.Metadata, want.Metadata)
		}
	}
	find := func(t *testing.T, acts []Activity) Activity {
		t.Helper()
		for _, a := range acts {
			if a.ID == id {
				return a
			}
		}
		t.Fatalf("activity %d missing from %d rows", id, len(acts))
		return Activity{}
	}

	// --- full row: list / page ---
	all, cursor, err := es.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if cursor != id {
		t.Fatalf("list cursor = %d, want %d", cursor, id)
	}
	full := find(t, all)
	assertFields(t, full)
	assertMetadata(t, full)
	if full.MainSeg == nil || *full.MainSeg != mainSeg {
		t.Fatalf("main_seg = %v, want %d", full.MainSeg, mainSeg)
	}

	byNode, _, err := es.ActivityList(&intentID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	assertFields(t, find(t, byNode))

	page, hasMore, err := es.ActivityPage(ActivitySessionFilter{NodeID: &intentID}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if hasMore {
		t.Fatal("page reports hasMore for a single row")
	}
	pageRow := find(t, page)
	assertFields(t, pageRow)
	assertMetadata(t, pageRow)
	if pageRow.MainSeg == nil || *pageRow.MainSeg != mainSeg {
		t.Fatalf("page main_seg = %v, want %d", pageRow.MainSeg, mainSeg)
	}

	// --- summary row: inherited (terminal-intent) list / page ---
	inherited, _, err := es.ActivityListForTerminalIntent(intentID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	summary := find(t, inherited)
	assertFields(t, summary)
	if summary.Metadata != nil {
		t.Fatalf("summary row must not select metadata, got %s", summary.Metadata)
	}
	if summary.MainSeg != nil {
		t.Fatalf("summary row must not select main_seg, got %v", *summary.MainSeg)
	}

	inheritedPage, hasMore, err := es.ActivityPageForTerminalIntent(intentID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if hasMore {
		t.Fatal("inherited page reports hasMore for a single row")
	}
	assertFields(t, find(t, inheritedPage))

	// --- trace row: summaries only, no detail/tokens/metadata/main_seg ---
	assertTrace := func(t *testing.T, acts []Activity) {
		t.Helper()
		got := find(t, acts)
		if got.NodeID == nil || *got.NodeID != intentID || got.Worker != want.Worker ||
			got.Kind != want.Kind || got.Tool != want.Tool || got.IsError != want.IsError ||
			got.Summary != want.Summary {
			t.Fatalf("trace row mismatch: %+v", got)
		}
		if got.Detail != "" || got.ToolUseID != "" || got.Metadata != nil || got.InputTokens != nil {
			t.Fatalf("trace row selected columns outside the summary set: %+v", got)
		}
	}

	trace, err := es.ActivityTrace(intentID, 100)
	if err != nil {
		t.Fatal(err)
	}
	assertTrace(t, trace)

	traceInherited, err := es.ActivityTraceForTerminalIntent(intentID, 100)
	if err != nil {
		t.Fatal(err)
	}
	assertTrace(t, traceInherited)

	search, err := es.ActivityTraceSearch(&intentID, "roundtrip summary", 100)
	if err != nil {
		t.Fatal(err)
	}
	assertTrace(t, search)

	searchInherited, err := es.ActivityTraceSearchForTerminalIntent(intentID, "roundtrip summary", 100)
	if err != nil {
		t.Fatal(err)
	}
	assertTrace(t, searchInherited)

	searchAll, err := es.ActivityTraceSearchTerminalIntents("roundtrip summary", 100)
	if err != nil {
		t.Fatal(err)
	}
	assertTrace(t, searchAll)

	// Exclude a different node id so this row is still returned.
	searchExcluding, err := es.ActivityTraceSearchExcluding(intentID+1_000_000, "roundtrip summary", 100)
	if err != nil {
		t.Fatal(err)
	}
	assertTrace(t, searchExcluding)

	// --- detail drill-down ---
	details, err := es.ActivityByIDs([]int64{id})
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 1 {
		t.Fatalf("ActivityByIDs returned %d rows, want 1", len(details))
	}
	detail := details[0]
	if detail.ID != id || detail.NodeID == nil || *detail.NodeID != intentID ||
		detail.Kind != want.Kind || detail.Tool != want.Tool || detail.IsError != want.IsError {
		t.Fatalf("detail row mismatch: %+v", detail)
	}
	assertDetail(t, detail)
	if got, err := es.ActivityDetail(id); err != nil || got != want.Detail {
		t.Fatalf("ActivityDetail = %q, %v; want %q", got, err, want.Detail)
	}

	inheritedDetails, err := es.ActivityByIDsForTerminalIntents([]int64{id})
	if err != nil {
		t.Fatal(err)
	}
	if len(inheritedDetails) != 1 {
		t.Fatalf("ActivityByIDsForTerminalIntents returned %d rows, want 1", len(inheritedDetails))
	}
	assertDetail(t, inheritedDetails[0])

	// --- findings audit insert (activity table, no main_seg) ---
	task, err := d.CreateTask("activity roundtrip", "audit insert", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("activity-roundtrip-%d.example.test", time.Now().UnixNano()),
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })

	taskStore := d.Exploration(task.ExplorationID)
	findingNodeID, err := taskStore.AddNode(KindFinding, map[string]any{"summary": "source"}, 5, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, findingNodeID, "test", "source", SeverityHigh, "source", "", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	auditSummary := "audit summary"
	_, audit, err := taskStore.AddFindingFollowUpIntent(findingID, findingNodeID, "audit detail", Activity{
		Worker:   "system",
		Kind:     "text",
		Summary:  auditSummary,
		Detail:   "audit detail",
		Metadata: json.RawMessage(`{"audit":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if audit.NodeID == nil {
		t.Fatalf("audit insert returned no node id: %+v", audit)
	}
	wantAuditSummary := fmt.Sprintf("%s #%d", auditSummary, *audit.NodeID)
	if audit.ID <= 0 || audit.CreatedAt.IsZero() || audit.Worker != "system" ||
		audit.Kind != "text" || audit.Summary != wantAuditSummary || audit.Detail != "audit detail" {
		t.Fatalf("audit insert returned %+v", audit)
	}
	auditRows, err := taskStore.ActivityByIDs([]int64{audit.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(auditRows) != 1 {
		t.Fatalf("audit row read-back returned %d rows, want 1", len(auditRows))
	}
	if auditRows[0].Detail != "audit detail" || auditRows[0].Kind != "text" {
		t.Fatalf("audit detail row mismatch: %+v", auditRows[0])
	}
	auditFull, _, err := taskStore.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range auditFull {
		if a.ID != audit.ID {
			continue
		}
		if a.Summary != wantAuditSummary || a.Kind != "text" || a.Worker != "system" {
			t.Fatalf("audit list row mismatch: %+v", a)
		}
		var meta map[string]any
		if err := json.Unmarshal(a.Metadata, &meta); err != nil || meta["audit"] != true {
			t.Fatalf("audit metadata = %s, %v", a.Metadata, err)
		}
	}

	// --- conversation_activities insert + reads ---
	conv, err := d.CreateConversation("mainagent", fmt.Sprintf("activity-roundtrip-%d", time.Now().UnixNano()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteConversation(conv.ID) })

	convID, err := d.AppendConvActivity(conv.ID, Activity{
		Worker:           "mainagent",
		Kind:             "tool_use",
		Tool:             "read_file",
		ToolUseID:        "toolu_conv",
		IsError:          true,
		Summary:          "conv summary",
		Detail:           "conv detail",
		InputTokens:      &inputTokens,
		OutputTokens:     &outputTokens,
		CacheReadTokens:  &cacheRead,
		CacheWriteTokens: &cacheWrite,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertConv := func(t *testing.T, got Activity) {
		t.Helper()
		if got.ID != convID || got.Worker != "mainagent" || got.Kind != "tool_use" ||
			got.Tool != "read_file" || got.ToolUseID != "toolu_conv" || !got.IsError ||
			got.Summary != "conv summary" || got.CreatedAt.IsZero() {
			t.Fatalf("conversation row mismatch: %+v", got)
		}
		if got.NodeID != nil || got.Metadata != nil || got.MainSeg != nil {
			t.Fatalf("conversation row selected columns it does not have: %+v", got)
		}
		if got.InputTokens == nil || *got.InputTokens != inputTokens ||
			got.OutputTokens == nil || *got.OutputTokens != outputTokens ||
			got.CacheReadTokens == nil || *got.CacheReadTokens != cacheRead ||
			got.CacheWriteTokens == nil || *got.CacheWriteTokens != cacheWrite {
			t.Fatalf("conversation token fields = %v/%v/%v/%v", got.InputTokens, got.OutputTokens, got.CacheReadTokens, got.CacheWriteTokens)
		}
	}

	convList, convCursor, err := d.ConvActivityList(conv.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if convCursor != convID || len(convList) != 1 {
		t.Fatalf("ConvActivityList = %d rows, cursor %d; want 1 row, cursor %d", len(convList), convCursor, convID)
	}
	assertConv(t, convList[0])

	convPage, convHasMore, err := d.ConvActivityPage(conv.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if convHasMore || len(convPage) != 1 {
		t.Fatalf("ConvActivityPage = %d rows, hasMore %v; want 1 row", len(convPage), convHasMore)
	}
	assertConv(t, convPage[0])

	if got, err := d.ConvActivityDetail(conv.ID, convID); err != nil || got != "conv detail" {
		t.Fatalf("ConvActivityDetail = %q, %v; want %q", got, err, "conv detail")
	}
}

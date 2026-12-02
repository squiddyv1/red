package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// The activity row shape. `activity`, `conversation_activities` and the audit row
// written by AddFindingFollowUpIntent all carry the same row. Every read and
// write of it is rendered from the canonical order defined here, so a column
// cannot be added, dropped or moved in one query without every scan and insert
// that shares the shape moving with it.
//
// Canonical order:
//
//	id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail,
//	metadata, created_at, input_tokens, output_tokens, cache_read_tokens,
//	cache_write_tokens, main_seg
//
// columnList renders it as SQL, scanActivity fills the matching Activity fields,
// and insertActivityRow renders the insertable part of it as an INSERT. Keep the
// three in this order.
//
// A shape selects the subset of columns one query needs. Shapes are read-only
// package values; treat them as constants.
type activityShape struct {
	aliased   bool // reads that join exploration_nodes must qualify with the `a.` alias
	nodeID    bool
	worker    bool
	kind      bool
	tool      bool
	toolUseID bool
	isError   bool
	summary   bool
	detail    bool
	metadata  bool
	createdAt bool
	tokens    bool // all four token columns
	mainSeg   bool
}

var (
	// activityFull is the list/scroll row: every column except detail, which is
	// lazy-loaded by id.
	activityFull = activityShape{nodeID: true, worker: true, kind: true, tool: true, toolUseID: true, isError: true, summary: true, metadata: true, createdAt: true, tokens: true, mainSeg: true}
	// activitySummary is the inherited (terminal-intent) row: activityFull minus
	// metadata and main_seg. Qualified because those queries join exploration_nodes.
	activitySummary = activityShape{aliased: true, nodeID: true, worker: true, kind: true, tool: true, toolUseID: true, isError: true, summary: true, createdAt: true, tokens: true}
	// activityTrace is the worker-trace row: summaries only, no token/time columns.
	activityTrace = activityShape{nodeID: true, worker: true, kind: true, tool: true, isError: true, summary: true}
	// activityTraceAliased is activityTrace for the inherited searches, which join
	// exploration_nodes and must qualify every column with the `a.` alias.
	activityTraceAliased = activityShape{aliased: true, nodeID: true, worker: true, kind: true, tool: true, isError: true, summary: true}
	// activityDetail is the trace drill-down: the annotations plus the detail blob.
	activityDetail = activityShape{nodeID: true, kind: true, tool: true, isError: true, detail: true}
	// activityDetailAliased is activityDetail for the inherited read, which joins
	// exploration_nodes.
	activityDetailAliased = activityShape{aliased: true, nodeID: true, kind: true, tool: true, isError: true, detail: true}
	// activityToolCall carries the full input/output detail and timestamp of one
	// tool_use or tool_result row for Repeat Probe inspection.
	activityToolCall = activityShape{nodeID: true, worker: true, kind: true, tool: true, toolUseID: true, isError: true, detail: true, createdAt: true}
	// convActivity is conversation_activities: activitySummary without node_id.
	convActivity = activityShape{worker: true, kind: true, tool: true, toolUseID: true, isError: true, summary: true, createdAt: true, tokens: true}
)

// columnList renders the shape as a SELECT column list in canonical order.
func (s activityShape) columnList() string {
	cols := make([]string, 0, 16)
	add := func(name string, text bool) {
		if s.aliased {
			name = "a." + name
		}
		if text {
			name = "COALESCE(" + name + ",'')"
		}
		cols = append(cols, name)
	}
	add("id", false)
	if s.nodeID {
		add("node_id", false)
	}
	if s.worker {
		add("worker", true)
	}
	if s.kind {
		add("kind", true)
	}
	if s.tool {
		add("tool", true)
	}
	if s.toolUseID {
		add("tool_use_id", true)
	}
	if s.isError {
		add("is_error", false)
	}
	if s.summary {
		add("summary", true)
	}
	if s.detail {
		add("detail", true)
	}
	if s.metadata {
		add("metadata", false)
	}
	if s.createdAt {
		add("created_at", false)
	}
	if s.tokens {
		add("input_tokens", false)
		add("output_tokens", false)
		add("cache_read_tokens", false)
		add("cache_write_tokens", false)
	}
	if s.mainSeg {
		add("main_seg", false)
	}
	return strings.Join(cols, ", ")
}

// scanActivity reads one row in activityShape order into an Activity. Only the
// fields the shape selected are read, so the column list and the destinations
// cannot drift apart.
func scanActivity(sc interface{ Scan(...any) error }, shape activityShape) (Activity, error) {
	var a Activity
	dst := make([]any, 0, 16)
	dst = append(dst, &a.ID)
	if shape.nodeID {
		dst = append(dst, &a.NodeID)
	}
	if shape.worker {
		dst = append(dst, &a.Worker)
	}
	if shape.kind {
		dst = append(dst, &a.Kind)
	}
	if shape.tool {
		dst = append(dst, &a.Tool)
	}
	if shape.toolUseID {
		dst = append(dst, &a.ToolUseID)
	}
	if shape.isError {
		dst = append(dst, &a.IsError)
	}
	if shape.summary {
		dst = append(dst, &a.Summary)
	}
	if shape.detail {
		dst = append(dst, &a.Detail)
	}
	if shape.metadata {
		dst = append(dst, &a.Metadata)
	}
	if shape.createdAt {
		dst = append(dst, &a.CreatedAt)
	}
	if shape.tokens {
		dst = append(dst, &a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens)
	}
	if shape.mainSeg {
		dst = append(dst, &a.MainSeg)
	}
	return a, sc.Scan(dst...)
}

// The two activity tables and their owning key. They are the only values
// insertActivityRow accepts for table/scopeCol; nothing user-supplied reaches the
// SQL.
const (
	activityTable     = "activity"
	activityScopeCol  = "exploration_id"
	convActivityTable = "conversation_activities"
	convScopeCol      = "conversation_id"
)

// queryRower is the subset of *sql.DB / *sql.Tx the insert needs, so the same
// helper serves the pool and an open transaction.
type queryRower interface {
	QueryRow(query string, args ...any) *sql.Row
}

// activityInsertSQL renders one activity row INSERT in canonical column order:
// the owning key first, then node_id/worker/kind/tool/tool_use_id/is_error/
// summary/detail/metadata/tokens/main_seg as the target table has them. Text
// columns are utf8-clean and written with NULLIF($n,”) here instead of per call
// site. main_seg is nullable with no default, so writing NULL is the same as
// omitting the column.
func activityInsertSQL(table, scopeCol string, scopeID int64, a Activity) (string, []any) {
	onActivity := table == activityTable
	cols := []string{scopeCol}
	vals := []string{"$1"}
	args := []any{scopeID}
	text := func(col, v string) {
		cols = append(cols, col)
		args = append(args, utf8Clean(v))
		vals = append(vals, fmt.Sprintf("NULLIF($%d,'')", len(args)))
	}
	plain := func(col string, v any) {
		cols = append(cols, col)
		args = append(args, v)
		vals = append(vals, fmt.Sprintf("$%d", len(args)))
	}
	if onActivity {
		plain("node_id", a.NodeID)
	}
	text("worker", a.Worker)
	text("kind", a.Kind)
	text("tool", a.Tool)
	text("tool_use_id", a.ToolUseID)
	plain("is_error", a.IsError)
	text("summary", a.Summary)
	text("detail", a.Detail)
	if onActivity {
		metadata := a.Metadata
		if len(metadata) == 0 {
			metadata = json.RawMessage(`{}`)
		}
		plain("metadata", metadata)
	}
	plain("input_tokens", a.InputTokens)
	plain("output_tokens", a.OutputTokens)
	plain("cache_read_tokens", a.CacheReadTokens)
	plain("cache_write_tokens", a.CacheWriteTokens)
	if onActivity {
		plain("main_seg", a.MainSeg)
	}
	q := "INSERT INTO " + table + "(" + strings.Join(cols, ", ") + ") VALUES (" +
		strings.Join(vals, ", ") + ") RETURNING id, created_at"
	return q, args
}

// insertActivityRow writes one activity row and returns its id and created_at.
// Callers that do not need created_at discard it.
func insertActivityRow(ex queryRower, table, scopeCol string, scopeID int64, a Activity) (int64, time.Time, error) {
	q, args := activityInsertSQL(table, scopeCol, scopeID, a)
	var id int64
	var createdAt time.Time
	err := ex.QueryRow(q, args...).Scan(&id, &createdAt)
	return id, createdAt, err
}

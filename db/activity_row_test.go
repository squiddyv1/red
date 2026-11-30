package db

import (
	"encoding/json"
	"strings"
	"testing"
)

// scanArityRecorder counts the destinations scanActivity asks for, without a
// database.
type scanArityRecorder struct{ dests int }

func (r *scanArityRecorder) Scan(dest ...any) error {
	r.dests = len(dest)
	return nil
}

// TestActivityShapeSQL pins the SQL rendered for every shared activity shape and
// for the row insert. These strings are the single source of truth for the
// activity row: a change here must be deliberate rather than drift between the
// duplicated lists this consolidation replaced.
func TestActivityShapeSQL(t *testing.T) {
	cases := []struct {
		name  string
		shape activityShape
		cols  string
	}{
		{
			name:  "full",
			shape: activityFull,
			cols:  `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg`,
		},
		{
			name:  "summary",
			shape: activitySummary,
			cols:  `a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''), a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens`,
		},
		{
			name:  "trace",
			shape: activityTrace,
			cols:  `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,'')`,
		},
		{
			name:  "trace-aliased",
			shape: activityTraceAliased,
			cols:  `a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')`,
		},
		{
			name:  "detail",
			shape: activityDetail,
			cols:  `id, node_id, COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(detail,'')`,
		},
		{
			name:  "detail-aliased",
			shape: activityDetailAliased,
			cols:  `a.id, a.node_id, COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.detail,'')`,
		},
		{
			name:  "conversation",
			shape: convActivity,
			cols:  `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.shape.columnList(); got != tc.cols {
				t.Fatalf("column list =\n  %s\nwant\n  %s", got, tc.cols)
			}
			// The scan destinations follow the same shape: if one list grows
			// without the other, the counts diverge here.
			rec := &scanArityRecorder{}
			if _, err := scanActivity(rec, tc.shape); err != nil {
				t.Fatal(err)
			}
			if want := strings.Count(tc.cols, ", ") + 1; rec.dests != want {
				t.Fatalf("scan destinations = %d, want %d columns", rec.dests, want)
			}
		})
	}
}

func TestActivityInsertSQL(t *testing.T) {
	a := Activity{
		Worker: "w", Kind: "k", Tool: "t", ToolUseID: "u",
		Summary: "s", Detail: "d", Metadata: json.RawMessage(`{"x":1}`),
	}

	got, args := activityInsertSQL(activityTable, activityScopeCol, 42, a)
	want := `INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg) VALUES ($1, $2, NULLIF($3,''), NULLIF($4,''), NULLIF($5,''), NULLIF($6,''), $7, NULLIF($8,''), NULLIF($9,''), $10, $11, $12, $13, $14, $15) RETURNING id, created_at`
	if got != want {
		t.Fatalf("activity insert =\n  %s\nwant\n  %s", got, want)
	}
	if len(args) != 15 || strings.Count(got, "$") != len(args) {
		t.Fatalf("activity insert has %d args for %d placeholders", len(args), strings.Count(got, "$"))
	}
	// Text arguments stay utf8-cleaned by the shared helper.
	invalid := string([]byte{'a', 0xff, 'b'})
	if _, args := activityInsertSQL(activityTable, activityScopeCol, 42, Activity{Worker: invalid}); args[2] != utf8Clean(invalid) {
		t.Fatalf("worker arg = %q, want utf8Clean(%q) = %q", args[2], invalid, utf8Clean(invalid))
	}

	got, args = activityInsertSQL(convActivityTable, convScopeCol, 7, a)
	want = `INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens) VALUES ($1, NULLIF($2,''), NULLIF($3,''), NULLIF($4,''), NULLIF($5,''), $6, NULLIF($7,''), NULLIF($8,''), $9, $10, $11, $12) RETURNING id, created_at`
	if got != want {
		t.Fatalf("conversation insert =\n  %s\nwant\n  %s", got, want)
	}
	if len(args) != 12 || strings.Count(got, "$") != len(args) {
		t.Fatalf("conversation insert has %d args for %d placeholders", len(args), strings.Count(got, "$"))
	}
}

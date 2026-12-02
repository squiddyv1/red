package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// TestDecomposeGoalsScopeApprovalFollowsGoalProvenance pins who may approve the
// target the goals decomposer copies out of the goal: an operator-authored goal
// is operator-approved, an agent-spawned goal keeps its row coverage-only.
func TestDecomposeGoalsScopeApprovalFollowsGoalProvenance(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	as := d.Assets()

	for _, tc := range []struct {
		name         string
		operatorGoal bool
		wantApproved bool
		wantSource   string
	}{
		{"operator goal", true, true, "manual"},
		{"agent goal", false, false, "agent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := d.CreateTaskWithOptions("goal scope provenance", "test scope.example.com", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

			turn := 0
			provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
				turn++
				var events []llm.StreamEvent
				if turn == 1 {
					events = []llm.StreamEvent{
						{Type: llm.SEToolUseStart, ToolID: "scope-call", ToolName: "add_task_scope"},
						{Type: llm.SEToolInputJSON, Text: `{"kind":"subdomain","value":"decomposed.example.com","reason":"named in the goal"}`},
						{Type: llm.SEMessageDelta, StopReason: "tool_use"},
					}
				} else {
					events = []llm.StreamEvent{
						{Type: llm.SETextDelta, Text: "done"},
						{Type: llm.SEMessageDelta, StopReason: "end_turn"},
					}
				}
				for _, ev := range events {
					if !yield(ev, nil) {
						return
					}
				}
			}}
			DecomposeGoalsWithProvider(context.Background(), provider, t.TempDir(), "test scope.example.com", "",
				as, d.Exploration(task.ExplorationID), task.ID, false, 0, nil, tc.operatorGoal)

			rows, err := as.ListTaskScope(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, row := range rows {
				if row.Kind != "subdomain" || row.Domain != "decomposed.example.com" {
					continue
				}
				found = true
				if row.ApprovedByOperator != tc.wantApproved || row.Source != tc.wantSource {
					t.Fatalf("decomposer scope row = approved=%v source=%q, want approved=%v source=%q",
						row.ApprovedByOperator, row.Source, tc.wantApproved, tc.wantSource)
				}
			}
			if !found {
				t.Fatalf("decomposer did not register the goal scope: %+v", rows)
			}
		})
	}
}

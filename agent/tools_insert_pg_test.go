package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestAddTaskScopeApprovalFollowsCaller pins the authorization split of
// add_task_scope: the goals decomposer copies scope from the operator's own task
// goal, so its rows must be operator-approved and grant egress; planner/worker
// widening stays coverage-only.
func TestAddTaskScopeApprovalFollowsCaller(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("scope approval", "goal-scope.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	as := d.Assets()
	store := d.Exploration(task.ExplorationID)

	call := func(tsx *ToolSet, value string) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"kind": "subdomain", "value": value, "reason": "test"})
		res, err := tsx.addTaskScope().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			t.Fatalf("add_task_scope(%s): %s", value, res.Flatten())
		}
	}

	// The goals decomposer reads the operator's goal: approved.
	goals := &ToolSet{as: as, ts: store, taskID: task.ID, worker: "goals", operatorScope: true}
	call(goals, "from-goal.example.com")

	// The planner widens on its own: coverage-only.
	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	planner.SetAssetStore(as, d.Companies())
	call(planner, "from-planner.example.com")

	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, row := range rows {
		got[row.Domain] = row.ApprovedByOperator
	}
	if !got["from-goal.example.com"] {
		t.Error("goals scope row is not operator-approved")
	}
	if got["from-planner.example.com"] {
		t.Error("planner scope row must stay coverage-only (unapproved)")
	}
}

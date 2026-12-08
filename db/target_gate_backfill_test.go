package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestTargetGateBackfillOnScopedTasks proves that the schema's idempotent
// backfill (upstream 0022) enables target_gate for active scoped tasks —
// company, task-level intercept rule, or task_scope — while leaving finished,
// unscoped and explicitly opted-out tasks alone. The backfill is re-run on every
// start, so the test re-applies the schema instead of a migration version.
func TestTargetGateBackfillOnScopedTasks(t *testing.T) {
	d, _, companies := testSetup(t)
	defer d.Close()
	suffix := time.Now().UnixNano()

	coID, _, _, _, _, err := companies.CreateCompanyWithScope(
		fmt.Sprintf("Backfill Target Corp %d", suffix), "",
		[]ScopeInput{{Kind: "domain", Value: fmt.Sprintf("backfill-%d.example.com", suffix)}}, "test", true)
	if err != nil {
		t.Fatalf("create company: %v", err)
	}
	t.Cleanup(func() { _ = companies.DeleteCompany(coID) })

	off := false
	newTask := func(name string, opts TaskCreateOptions) *Task {
		t.Helper()
		task, err := d.CreateTaskWithOptions(name, "goal", opts)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task
	}

	companyTask := newTask("active-company", TaskCreateOptions{CompanyIDs: []int64{coID}})
	ruleTask := newTask("active-rule", TaskCreateOptions{
		InterceptRules: []TaskInterceptRuleInput{{Kind: "exact_domain", Pattern: fmt.Sprintf("rule-%d.example.com", suffix), Action: "allow", Enabled: true}},
	})
	scopeTask := newTask("active-task-scope", TaskCreateOptions{})
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1, 'root_domain', $2, 'manual')`,
		scopeTask.ID, fmt.Sprintf("scoped-%d.example.com", suffix)); err != nil {
		t.Fatalf("insert task_scope: %v", err)
	}
	doneTask := newTask("done-company", TaskCreateOptions{CompanyIDs: []int64{coID}})
	unscopedTask := newTask("active-unscoped", TaskCreateOptions{})
	optOutTask := newTask("explicit-opt-out", TaskCreateOptions{CompanyIDs: []int64{coID}, TargetGate: &off})
	updatedOffTask := newTask("updated-opt-out", TaskCreateOptions{CompanyIDs: []int64{coID}})
	if _, err := d.UpdateTask(updatedOffTask.ID, TaskPatch{TargetGate: &off}); err != nil {
		t.Fatalf("UpdateTask opt-out: %v", err)
	}

	// The scoped default applies at creation: company- and rule-scoped tasks are
	// gated, an explicit false is remembered as an opt-out.
	if !companyTask.TargetGate || !ruleTask.TargetGate {
		t.Fatalf("scoped tasks must default the target gate on: company=%v rule=%v", companyTask.TargetGate, ruleTask.TargetGate)
	}
	if optOutTask.TargetGate {
		t.Fatal("an explicit target_gate=false must not be overridden at creation")
	}
	var optOutStored bool
	if err := d.QueryRow(`SELECT target_gate_opt_out FROM tasks WHERE id=$1`, optOutTask.ID).Scan(&optOutStored); err != nil || !optOutStored {
		t.Fatalf("explicit opt-out not persisted: %v %v", optOutStored, err)
	}

	// Simulate the pre-backfill state: every task starts with the gate off and no
	// recorded opt-out; the finished task is marked done.
	for _, id := range []int64{companyTask.ID, ruleTask.ID, scopeTask.ID, doneTask.ID, unscopedTask.ID} {
		if _, err := d.Exec(`UPDATE tasks SET target_gate=FALSE, target_gate_opt_out=FALSE WHERE id=$1`, id); err != nil {
			t.Fatalf("reset legacy task %d: %v", id, err)
		}
	}
	if _, err := d.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, doneTask.ID); err != nil {
		t.Fatalf("mark done: %v", err)
	}

	// The schema re-applies the guarded backfill on every start.
	if err := applySchemaWithRetry(context.Background(), d, time.Sleep); err != nil {
		t.Fatalf("re-apply schema: %v", err)
	}

	check := func(name string, id int64, wantGate, wantOptOut bool) {
		t.Helper()
		var gate, optOut bool
		if err := d.QueryRow(`SELECT target_gate, target_gate_opt_out FROM tasks WHERE id=$1`, id).Scan(&gate, &optOut); err != nil {
			t.Fatalf("%s: query: %v", name, err)
		}
		if gate != wantGate || optOut != wantOptOut {
			t.Errorf("%s (id=%d): got target_gate=%v opt_out=%v, want %v %v", name, id, gate, optOut, wantGate, wantOptOut)
		}
	}
	check("active-company", companyTask.ID, true, false)
	check("active-rule", ruleTask.ID, true, false)
	check("active-task-scope", scopeTask.ID, true, false)
	check("done-company", doneTask.ID, false, false)
	check("active-unscoped", unscopedTask.ID, false, false)
	check("explicit-opt-out", optOutTask.ID, false, true)
	check("updated-opt-out", updatedOffTask.ID, false, true)

	// Re-running the backfill is a no-op: the operator's opt-out survives and the
	// already-enabled tasks stay enabled.
	if err := applySchemaWithRetry(context.Background(), d, time.Sleep); err != nil {
		t.Fatalf("third schema apply: %v", err)
	}
	check("explicit-opt-out after re-run", optOutTask.ID, false, true)
	check("updated-opt-out after re-run", updatedOffTask.ID, false, true)
	check("active-company after re-run", companyTask.ID, true, false)
}

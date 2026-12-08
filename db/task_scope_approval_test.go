package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestTaskScopeOperatorApprovalBackfill proves the schema's idempotent
// "source='manual' means operator" backfill (upstream 0023): legacy manual rows
// become approved_by_operator=true on the next start, while agent and auto rows
// stay coverage-only. The backfill runs on every start, so the test re-applies
// the schema rather than replaying a migration.
func TestTaskScopeOperatorApprovalBackfill(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer d.Close()
	suffix := time.Now().UnixNano()

	coID, _, _, _, _, err := companies.CreateCompanyWithScope(
		fmt.Sprintf("Scope Approval Corp %d", suffix), "",
		[]ScopeInput{{Kind: "domain", Value: fmt.Sprintf("approval-%d.example.com", suffix)}}, "test", true)
	if err != nil {
		t.Fatalf("create company: %v", err)
	}
	t.Cleanup(func() { _ = companies.DeleteCompany(coID) })

	task, err := d.CreateTask("scope approval backfill", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	// Insert legacy rows directly with approved_by_operator=FALSE.
	seeds := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'manual-legacy.test', 'manual', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '198.51.100.10/32'::cidr, 'manual', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator) VALUES ($1, 'company', $2, 'manual', FALSE)`, []any{task.ID, coID}},
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'agent-legacy.test', 'agent', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '198.51.100.20/32'::cidr, 'agent', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'auto-legacy.test', 'auto', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '198.51.100.30/32'::cidr, 'auto', FALSE)`, []any{task.ID}},
	}
	for _, seed := range seeds {
		if _, err := d.Exec(seed.sql, seed.args...); err != nil {
			t.Fatalf("seed legacy row: %v", err)
		}
	}

	if err := applySchemaWithRetry(context.Background(), d, time.Sleep); err != nil {
		t.Fatalf("re-apply schema: %v", err)
	}

	rows, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	if len(rows) != len(seeds) {
		t.Fatalf("expected %d task_scope rows, got %d", len(seeds), len(rows))
	}
	manualCount, agentCount, autoCount := 0, 0, 0
	for _, row := range rows {
		switch row.Source {
		case "manual":
			manualCount++
			if !row.ApprovedByOperator {
				t.Errorf("legacy manual row %+v was not backfilled to approved_by_operator=true", row)
			}
		case "agent":
			agentCount++
			if row.ApprovedByOperator {
				t.Errorf("legacy agent row %+v was unexpectedly approved", row)
			}
		case "auto":
			autoCount++
			if row.ApprovedByOperator {
				t.Errorf("legacy auto row %+v was unexpectedly approved", row)
			}
		}
	}
	if manualCount != 3 || agentCount != 2 || autoCount != 2 {
		t.Fatalf("unexpected source counts manual=%d agent=%d auto=%d", manualCount, agentCount, autoCount)
	}
}

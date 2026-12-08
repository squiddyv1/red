package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestTaskScopeEgressRoundTripsThroughTaskArchive keeps the fork's archive
// feature working with frozen company egress: archiving revokes the materialized
// rows, and restoring brings the approved grant's snapshot back rather than
// leaving the task with no egress.
func TestTaskScopeEgressRoundTripsThroughTaskArchive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	suffix := time.Now().UnixNano()
	companyID, _, _, _, _, err := d.Companies().CreateCompanyWithScope(
		fmt.Sprintf("archive-egress-%d", suffix), "",
		[]ScopeInput{{Kind: "domain", Value: fmt.Sprintf("frozen-%d.test", suffix)}},
		"test fixture",
		true)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("archive egress", "keep frozen egress", TaskCreateOptions{CompanyIDs: []int64{companyID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	frozenRows := func() int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM task_scope_egress WHERE task_id=$1`, task.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if frozenRows() == 0 {
		t.Fatal("approved company grant produced no egress snapshot")
	}

	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rawRowCount(snapshot.Tables["task_scope_egress"]) == 0 {
		t.Fatal("archive snapshot dropped the frozen company egress")
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if frozenRows() != 0 {
		t.Fatal("archiving left the task's egress proxy open")
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, int64((10 * time.Minute).Seconds())); err != nil {
		t.Fatal(err)
	}
	if frozenRows() == 0 {
		t.Fatal("restore did not bring the frozen company egress back")
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
}

// TestTaskEgressGrants checks the gate-facing view: the task's approved rows plus
// the entries approved company grants froze, normalized as the proxy builds them.
func TestTaskEgressGrants(t *testing.T) {
	dsn, name := scratchDSN(t, "egress_grants")
	defer dropScratchDB(t, name)
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	var companyID, expID, taskID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('Grant Corp', 'grant corp') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatalf("insert company: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('grant fixture') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('grants', 'grants', 'grants', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	seeds := []struct {
		stmt string
		args []any
	}{
		{`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '192.0.2.5/32', 'manual', true)`, []any{taskID}},
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'unapproved.test', 'agent', false)`, []any{taskID}},
		{`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator) VALUES ($1, 'company', $2, 'manual', true)`, []any{taskID, companyID}},
		{`INSERT INTO task_scope_egress(task_id, kind, value, company_id) VALUES ($1, 'domain', '*.Lab.test', $2), ($1, 'cidr', '198.51.100.0/24', $2)`, []any{taskID, companyID}},
	}
	for _, s := range seeds {
		if _, err := d.Exec(s.stmt, s.args...); err != nil {
			t.Fatalf("seed (%s): %v", s.stmt, err)
		}
	}
	grants, err := d.TaskEgressGrants(taskID)
	if err != nil {
		t.Fatalf("TaskEgressGrants: %v", err)
	}
	byKind := map[string]map[string]bool{}
	for _, g := range grants {
		if byKind[g.Kind] == nil {
			byKind[g.Kind] = map[string]bool{}
		}
		byKind[g.Kind][g.Value] = true
	}
	for _, want := range []string{"lab.test"} {
		if !byKind["domain"][want] {
			t.Errorf("domains %v, want %s", byKind["domain"], want)
		}
	}
	for _, bad := range []string{"unapproved.test", "*.lab.test", "*.Lab.test"} {
		if byKind["domain"][bad] {
			t.Errorf("domains %v, must not hold %s", byKind["domain"], bad)
		}
	}
	// net::text may render a /32 with or without the prefix length.
	cidrOK := false
	for v := range byKind["cidr"] {
		if strings.HasPrefix(v, "192.0.2.5") {
			cidrOK = true
		}
	}
	if !cidrOK {
		t.Errorf("cidrs %v, want the approved 192.0.2.5", byKind["cidr"])
	}
	if !byKind["cidr"]["198.51.100.0/24"] {
		t.Errorf("cidrs %v, want the frozen company range", byKind["cidr"])
	}
	if len(byKind["cidr"]) != 2 {
		t.Errorf("cidrs %v, want exactly the approved ip and the frozen company range", byKind["cidr"])
	}
	if got, err := d.TaskEgressGrants(0); err != nil || got != nil {
		t.Errorf("TaskEgressGrants(0) = %v, %v, want nil, nil", got, err)
	}
}

// A company egress read error is not swallowed: the gate must report an
// unavailable grant set instead of silently narrowing it.
func TestTaskEgressGrantsPropagatesCompanyReadError(t *testing.T) {
	dsn, name := scratchDSN(t, "egress_read_error")
	defer dropScratchDB(t, name)
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	var companyID, expID, taskID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('Read Error Corp', 'read error corp') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatalf("insert company: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('read error fixture') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('read error', 'read error', 'read error', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator)
VALUES ($1, 'company', $2, 'manual', true)`, taskID, companyID); err != nil {
		t.Fatalf("insert approved company scope: %v", err)
	}
	if _, err := d.Exec(`ALTER TABLE task_scope_egress RENAME TO task_scope_egress_hidden`); err != nil {
		t.Fatalf("hide company egress table: %v", err)
	}
	if _, err := d.TaskEgressGrants(taskID); err == nil {
		t.Fatal("TaskEgressGrants returned no error while the company egress table was unreadable")
	}
}

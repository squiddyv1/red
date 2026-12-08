package db

import (
	"fmt"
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

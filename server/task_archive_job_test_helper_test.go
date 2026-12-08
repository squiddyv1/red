package server

import (
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// settleTaskArchiveJob runs archive id's queued job and waits until it leaves
// its queued and active states, then returns the archive. The server's own
// archive worker can claim the job first; runOneTaskArchiveJob then finds
// nothing to run and returns at once, before the job's work is visible.
func settleTaskArchiveJob(t *testing.T, s *Server, id int64) *db.TaskArchive {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		_ = s.runOneTaskArchiveJob()
		a, err := s.m.pg.GetTaskArchive(id)
		if errors.Is(err, db.ErrTaskArchiveNotFound) {
			return nil
		}
		if err != nil {
			t.Fatalf("archive %d: %v", id, err)
		}
		if a == nil {
			return nil
		}
		switch a.State {
		case db.ArchiveQueued, db.Archiving, db.RestoreQueued, db.Restoring, db.DeleteQueued, db.Deleting:
		default:
			return a
		}
		if time.Now().After(deadline) {
			t.Fatalf("archive %d still %s after 30s", id, a.State)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// runTaskArchiveJob is settleTaskArchiveJob for a job that must succeed.
func runTaskArchiveJob(t *testing.T, s *Server, id int64) {
	t.Helper()
	a := settleTaskArchiveJob(t, s, id)
	if a != nil && (a.State == db.ArchiveFailed || a.State == db.RestoreFailed || a.State == db.DeleteFailed) {
		t.Fatalf("archive %d ended %s: %s", id, a.State, a.Error)
	}
}

package enrich

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestCloseWaitsForInFlightJob is the regression test for ticket 36: Close must
// drain the worker pool, so an UpsertIP/UpsertHTTPService already running cannot
// outlive Close and race a closing PG pool.
func TestCloseWaitsForInFlightJob(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var runs atomic.Int32

	e := &Engine{
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
		exec: func(job) {
			if runs.Add(1) == 1 {
				close(started)
			}
			<-release
		},
	}
	e.start(1)
	e.ProbeSite(context.Background(), 1, "http://example.invalid/")

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("job never started")
	}

	closed := make(chan struct{})
	go func() {
		e.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a job was still in flight")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the in-flight job finished")
	}

	// Close is idempotent.
	e.Close()
	e.Close()

	// No worker may still be running after Close: a job enqueued now is never run.
	// Enqueue after Close must also neither panic nor block.
	before := runs.Load()
	e.ProbeSite(context.Background(), 2, "http://example.invalid/2")
	time.Sleep(100 * time.Millisecond)
	if got := runs.Load(); got != before {
		t.Fatalf("worker still running after Close: %d extra job(s) ran", got-before)
	}
}

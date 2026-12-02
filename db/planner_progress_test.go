package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

// These need PostgreSQL (ARTEX_PG_DSN); they skip without it.

func planningFixture(t *testing.T) (*DB, *ExplorationStore, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("planning breaker fixture", "compare fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	if _, err := s.AddGoal(map[string]any{"text": "compare fixtures"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	return d, s, task.ID
}

// tripBreaker records MaxPlanningFailures failed rounds on the current input.
func tripBreaker(t *testing.T, s *ExplorationStore) {
	t.Helper()
	ctx := context.Background()
	for range MaxPlanningFailures {
		snap, err := s.PlanningSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		next := time.Now().Add(30 * time.Second)
		if err := s.SavePlanningProgress(ctx, snap, "stalled", "fixture empty round", &next); err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.PlanningProgress(ctx)
	if err != nil || p.State != "needs_attention" {
		t.Fatalf("breaker not tripped: %+v %v", p, err)
	}
}

func planningAllowedLater(t *testing.T, s *ExplorationStore) bool {
	t.Helper()
	ok, err := s.PlanningAllowed(context.Background(), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// The retry schedule itself; no PostgreSQL needed.
func TestPlanningRetryDelaySchedule(t *testing.T) {
	for failures, want := range map[int]time.Duration{1: 30 * time.Second, 2: 5 * time.Minute, 3: 30 * time.Minute} {
		if got, ok := PlanningRetryDelay(failures); !ok || got != want {
			t.Errorf("failures=%d: delay=%v ok=%v, want %v", failures, got, ok, want)
		}
	}
	for _, failures := range []int{0, MaxPlanningFailures + 1, MaxPlanningFailures + 2} {
		if got, ok := PlanningRetryDelay(failures); ok {
			t.Errorf("failures=%d: delay=%v, want no further retry", failures, got)
		}
	}
}

// A retrying save (provider, storage or timeout error) counts like an empty
// round and never resets the counter. Each failure on unchanged input waits
// longer, 30 s, 5 min, then 30 min, and the failure after the 30 min wait
// stops at needs_attention instead of retrying forever. The stored next_check
// is compared with the injected failure time.
func TestPlanningRetryBackoffThenNeedsAttention(t *testing.T) {
	_, s, _ := planningFixture(t)
	ctx := context.Background()
	snap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	allowedAt := func(at time.Time) bool {
		t.Helper()
		ok, err := s.PlanningAllowed(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for i, wait := range []time.Duration{30 * time.Second, 5 * time.Minute, 30 * time.Minute} {
		if err := s.RecordPlanningRetry(ctx, snap, "synthetic provider outage", now); err != nil {
			t.Fatal(err)
		}
		p, err := s.PlanningProgress(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if p.State != "retrying" || p.Failures != i+1 || p.NextCheck == nil || !p.NextCheck.Equal(now.Add(wait)) {
			t.Fatalf("failure %d: %+v, want retrying with next_check=%v (+%v)", i+1, p, now.Add(wait), wait)
		}
		if allowedAt(now.Add(wait - time.Second)) {
			t.Fatalf("failure %d: planning allowed before the %v wait ended", i+1, wait)
		}
		if !allowedAt(now.Add(wait)) {
			t.Fatalf("failure %d: planning still held at next_check", i+1)
		}
		now = now.Add(wait) // the next attempt runs at the deadline
	}
	if err := s.RecordPlanningRetry(ctx, snap, "synthetic provider outage", now); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PlanningProgress(ctx); err != nil || p.State != "needs_attention" || p.Failures != MaxPlanningFailures+1 || p.NextCheck != nil {
		t.Fatalf("failure after the 30 min wait: %+v %v, want needs_attention without a next check", p, err)
	}
	if planningAllowedLater(t, s) {
		t.Fatal("a persistent error keeps consuming provider calls")
	}
	if err := s.SavePlanningProgress(ctx, snap, "retrying", "x", nil); err == nil {
		t.Fatal("SavePlanningProgress recorded a retrying round without its backoff")
	}
	// Real progress still resets the counter.
	if err := s.SavePlanningProgress(ctx, snap, "active", "work dispatched", nil); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PlanningProgress(ctx); err != nil || p.Failures != 0 || p.State != "active" {
		t.Fatalf("after progress: %+v %v", p, err)
	}
}

// Nodes the planner writes do not re-arm the breaker; worker and human nodes,
// a planner intent that a worker moved, task scope set by a human, and assets
// linked to the task do.
func TestPlanningFingerprintPlannerWritesVersusNewInput(t *testing.T) {
	d, s, taskID := planningFixture(t)
	tripBreaker(t, s)

	// Planner writes: a fact, a hint, a scheduled intent, agent task scope.
	if _, err := s.AddNode("fact", map[string]any{"summary": "planner note"}, 0, "confirmed", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddNode("hint", map[string]any{"text": "planner hint"}, 0, "active", "planner", nil); err != nil {
		t.Fatal(err)
	}
	intent, err := s.AddIntent(map[string]any{"summary": "scheduled planner step", "not_before": time.Now().Add(time.Hour).Format(time.RFC3339)}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, value, source, reason) VALUES($1,'keyword','planner-widened','agent','fixture')`, taskID); err != nil {
		t.Fatal(err)
	}
	if planningAllowedLater(t, s) {
		t.Fatal("planner-written nodes or agent scope re-armed the breaker")
	}

	rootDomain := "fixture-" + strings.ReplaceAll(time.Now().Format("150405.000000000"), ".", "") + ".test"
	reopen := []struct {
		name string
		do   func() error
	}{
		{"worker fact", func() error {
			_, err := s.AddNode("fact", map[string]any{"summary": "worker observed fixture C"}, 0, "confirmed", "worker-1", nil)
			return err
		}},
		{"human hint", func() error {
			_, err := s.AddNode("hint", map[string]any{"text": "operator hint"}, 0, "active", "human", nil)
			return err
		}},
		{"planner intent moved by a human", func() error { return s.SetIntentState(intent, "paused") }},
		{"manual task scope", func() error {
			_, err := d.Exec(`INSERT INTO task_scope(task_id, kind, value, source, reason) VALUES($1,'keyword','operator-added','manual','fixture')`, taskID)
			return err
		}},
		{"manual task scope removed", func() error {
			_, err := d.Exec(`DELETE FROM task_scope WHERE task_id=$1 AND source='manual' AND value='operator-added'`, taskID)
			return err
		}},
		{"asset linked to the task", func() error {
			_, err := d.Exec(`INSERT INTO assets(type, domain, root_domain, task_ids) VALUES('subdomain', $1, $2, ARRAY[$3::bigint])`,
				"a"+strings.ReplaceAll(time.Now().Format("150405.000000000"), ".", "")+"."+rootDomain, rootDomain, taskID)
			return err
		}},
	}
	for _, step := range reopen {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !planningAllowedLater(t, s) {
			t.Fatalf("%s did not reopen planning", step.name)
		}
		tripBreaker(t, s) // re-arm on the new input for the next step
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 AND $2::bigint = ANY(task_ids)`, rootDomain, taskID)
	})
}

func TestPlanningProgressWaitValidationAndRestart(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("isolated wait validation", "unfinished comparison", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	if _, err = s.AddGoal(map[string]any{"text": "unfinished comparison"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	due := now.Add(time.Hour)
	intent, err := s.AddIntent(map[string]any{"summary": "future observation", "not_before": due.Format(time.RFC3339)}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	next, err := s.ValidatePlanningWait(t.Context(), []int64{intent}, "requires future observation", now)
	if err != nil || !next.After(now) {
		t.Fatal(next, err)
	}
	for _, ids := range [][]int64{nil, {intent, intent}, {-1}, {999999999}} {
		if _, err = s.ValidatePlanningWait(t.Context(), ids, "waiting", now); err == nil {
			t.Fatal("accepted invalid references", ids)
		}
	}
	if _, err = s.ValidatePlanningWait(t.Context(), []int64{intent}, "waiting", due.Add(time.Second)); err == nil {
		t.Fatal("due work cannot justify waiting")
	}
	_, err = d.Exec(`UPDATE exploration_nodes SET payload=jsonb_set(payload,'{not_before_unix}',to_jsonb((payload->>'not_before_unix')::text)) WHERE id=$1`, intent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ValidatePlanningWait(t.Context(), []int64{intent}, "waiting", now); err == nil {
		t.Fatal("string encoded due time cannot be claimed and must not justify waiting")
	}
	snap, err := s.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err = s.SavePlanningProgress(t.Context(), snap, "stalled", "empty", &next); err != nil {
			t.Fatal(err)
		}
	}
	reopened := d.Exploration(task.ExplorationID)
	status, err := reopened.PlanningProgress(t.Context())
	if err != nil || status.State != "needs_attention" || status.Failures != 3 {
		t.Fatal(status, err)
	}
	if _, err = reopened.AppendActivity(Activity{Worker: "planner", Kind: "text", Summary: "another empty response"}); err != nil {
		t.Fatal(err)
	}
	allowed, err := reopened.PlanningAllowed(t.Context(), now.Add(24*time.Hour))
	if err != nil || allowed {
		t.Fatal("activity must not reset recovery", allowed, err)
	}
	if err = reopened.UpdateGoalPayload(mustPlanningGoal(t, d, task.ExplorationID), "updated user goal", ""); err != nil {
		t.Fatal(err)
	}
	allowed, err = reopened.PlanningAllowed(t.Context(), now)
	if err != nil || !allowed {
		t.Fatal("goal edit must reopen recovery", allowed, err)
	}
}

func mustPlanningGoal(t *testing.T, d *DB, exp int64) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, exp).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// Scheduling is stored in the payload and a scheduled intent is not claimable
// before it is due.
func TestIntentScheduleNotClaimableEarly(t *testing.T) {
	_, s, _ := planningFixture(t)
	due := time.Now().Add(time.Hour).Truncate(time.Second)
	id, err := s.AddIntent(map[string]any{"summary": "later work", "not_before": due.Format(time.RFC3339)}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	ready, err := s.ReadyFrontier(10)
	if err != nil || len(ready) != 0 {
		t.Fatalf("scheduled work was ready: %v %v", ready, err)
	}
	if n, err := s.CountReadyIntents(); err != nil || n != 0 {
		t.Fatalf("count ready=%d err=%v", n, err)
	}
	if won, err := s.ClaimIntent(id, "fixture"); err != nil || won {
		t.Fatalf("scheduled intent claimed before due: won=%v err=%v", won, err)
	}
	if n, err := s.Frontier(10); err != nil || len(n) != 1 {
		t.Fatalf("frontier must still show scheduled work: %v %v", n, err)
	}
}

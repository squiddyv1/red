package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// TestStatsCountsIntentAndGoalStates pins the per-task counters /api/stats
// reports. They are computed with COUNT(*) FILTER instead of loading every node
// payload, so the output must not change.
func TestStatsCountsIntentAndGoalStates(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("stats counters", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	// Keep the engine away from the seeded states: a started task would claim the
	// open intent and change the running count under the assertion.
	if err := m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}

	// Construct the server before seeding: its restore pass resets "leftover"
	// running intents, which would otherwise race the rows this test asserts on.
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := m.pg.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, state)
VALUES ($1,'intent','{}','running'), ($1,'intent','{}','running'),
       ($1,'intent','{}','done'),
       ($1,'goal','{}','met'), ($1,'goal','{}','open'), ($1,'goal','{}','open')`,
		task.ExpID); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/stats?task="+task.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status=%d body=%s", rec.Code, rec.Body.String())
	}
	var probe struct {
		ActiveTask struct {
			InFlight   int `json:"in_flight"`
			GoalsTotal int `json:"goals_total"`
			GoalsMet   int `json:"goals_met"`
		} `json:"active_task"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &probe); err != nil {
		t.Fatal(err)
	}
	if probe.ActiveTask.InFlight != 2 {
		t.Fatalf("in_flight=%d, want 2", probe.ActiveTask.InFlight)
	}
	if probe.ActiveTask.GoalsTotal != 3 || probe.ActiveTask.GoalsMet != 1 {
		t.Fatalf("goals=%d/%d, want 1/3", probe.ActiveTask.GoalsMet, probe.ActiveTask.GoalsTotal)
	}
}

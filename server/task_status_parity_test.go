package server

import "testing"

// The task list the UI renders and the list_tasks output the orchestration
// agent sees must report the same status for the same Task. They used to
// diverge: deriveTaskStatus lacked the queued and chain-exhausted cases and
// panicked on a nil task.
func TestAgentAndUITaskStatusAgree(t *testing.T) {
	t.Parallel()
	engine := NewEngine(nil)
	engine.started.Store("exhausted", true)
	profileID := int64(11)

	exhausted := &Task{ID: "exhausted", Status: "running"}
	exhausted.setLLMState(&profileID, nil, []int64{profileID}, 1, "chain_exhausted", "quota exhausted")

	cases := []struct {
		name string
		task *Task
	}{
		{name: "queued", task: &Task{ID: "queued", Status: "running", Queued: true}},
		{name: "chain exhausted while started", task: exhausted},
		{name: "nil task", task: nil},
	}
	s := &Server{engine: engine}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ui := s.resolvedTaskStatus(tc.task)
			agent := s.deriveTaskStatus(tc.task)
			if agent != ui {
				t.Fatalf("agent list_tasks status=%q, UI status=%q; they must agree", agent, ui)
			}
		})
	}
}

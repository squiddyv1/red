package server

import (
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type plannerLoopProvider struct {
	calls    atomic.Int32
	response func(int, llm.CompletionRequest) (llm.Message, string, error)
}

func (p *plannerLoopProvider) Complete(ctx context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m, s, e := p.response(int(p.calls.Add(1)), r)
	return m, s, llm.Usage{}, e
}

func (p *plannerLoopProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) { y(llm.StreamEvent{}, context.Canceled) }
}

func planningLoopText(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: text}}}
}

func planningLoopTool(name string, input any) llm.Message {
	raw, _ := json.Marshal(input)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "loop-tool", Name: name, Input: raw}}}
}

func planningLoopFixture(t *testing.T) (*Manager, *Task, *Engine) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTaskWithOptions("Offline regression: compare supplied fixtures, no network or commands.", "Compare fixture A and B; keep goal open until comparison is checked", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = task.Store.AddGoal(map[string]any{"text": task.Goal}, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err = m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if err = m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	e.debounce = time.Millisecond
	t.Cleanup(func() {
		e.StopTask(task.ID)
		if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
			_ = m.pg.DeleteTask(id)
		}
	})
	return m, task, e
}

func fixturePlanningWorker(t *testing.T) (*agent.Worker, *plannerLoopProvider) {
	t.Helper()
	p := &plannerLoopProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return planningLoopTool("record_fact", map[string]any{"summary": "Fixture worker executed the queued comparison", "evidence": "fixture A=2, fixture B=3; difference=1", "checkpoint": "Comparison recorded; final acceptance still pending"}), "tool_use", nil
		}
		return planningLoopText("Fixture comparison recorded; final goal acceptance is still pending."), "end_turn", nil
	}}
	w := agent.NewWorker(p, "fixture-worker", t.TempDir(), nil, 100000, 4)
	w.SetNonStreaming(func() bool { return true })
	return w, p
}

func waitPlanning(t *testing.T, limit time.Duration, check func() bool) {
	t.Helper()
	until := time.Now().Add(limit)
	for time.Now().Before(until) {
		if check() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("planning condition did not become true before timeout")
}

func planningRows(t *testing.T, m *Manager, task *Task) int {
	t.Helper()
	var n int
	if err := m.pg.QueryRow(`SELECT count(*) FROM planner_progress WHERE exploration_id=$1`, task.ExpID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func seedNeedsAttention(t *testing.T, task *Task) {
	t.Helper()
	snap, err := task.Store.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SavePlanningProgress(t.Context(), snap, "needs_attention", "provider refused the request", nil); err != nil {
		t.Fatal(err)
	}
}

// GET /api/tasks/{id} carries the task's planner_progress row as planning and
// leaves it out when there is none; the task list does not carry it.
func TestTaskDetailPlanningState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("planning detail probe", "keep the goal open", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
			_ = m.pg.DeleteTask(id)
		}
	})
	do := func(method, path string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	path := "/api/tasks/" + task.ID
	code, body := do("GET", path)
	if _, ok := body["planning"]; code != 200 || ok {
		t.Fatalf("no planner_progress row: %d planning=%v, want 200 without planning", code, body["planning"])
	}

	snap, err := task.Store.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	failedAt := time.Now().Truncate(time.Second)
	if err := task.Store.RecordPlanningRetry(t.Context(), snap, "synthetic provider outage", failedAt); err != nil {
		t.Fatal(err)
	}
	code, body = do("GET", path)
	planning, ok := body["planning"].(map[string]any)
	if code != 200 || !ok {
		t.Fatalf("retrying row: %d %v, want a planning object", code, body["planning"])
	}
	next, _ := planning["next_check_at"].(string)
	at, err := time.Parse(time.RFC3339, next)
	if planning["state"] != "retrying" || planning["reason"] != "synthetic provider outage" || planning["failures"] != float64(1) ||
		err != nil || !at.Equal(failedAt.Add(30*time.Second)) {
		t.Fatalf("planning=%v, want retrying, the reason, failures 1 and next_check_at 30 s after the failure", planning)
	}

	if err := task.Store.SavePlanningProgress(t.Context(), snap, "needs_attention", "provider refused the request", nil); err != nil {
		t.Fatal(err)
	}
	_, body = do("GET", path)
	planning, ok = body["planning"].(map[string]any)
	if v, present := planning["next_check_at"]; !ok || planning["state"] != "needs_attention" || !present || v != nil {
		t.Fatalf("needs_attention: planning=%v, want next_check_at null", body["planning"])
	}

	code, list := do("GET", "/api/tasks")
	raw, _ := json.Marshal(list)
	if code != 200 || strings.Contains(string(raw), `"planning"`) {
		t.Fatalf("task list: %d, carries planning=%v; the list endpoint is unchanged", code, strings.Contains(string(raw), `"planning"`))
	}

	if err := task.Store.ResetPlanningProgress(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, body = do("GET", path); body["planning"] != nil {
		t.Fatalf("after a reset: planning=%v, want it left out", body["planning"])
	}
}

func plannerControlServer(t *testing.T) (*Manager, *Server, *Task, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("planning control probe", "keep the goal open", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
			_ = m.pg.DeleteTask(id)
		}
	})
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	return m, s, task, token
}

func controlRequest(t *testing.T, s *Server, token, taskID, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskID+"/control", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// resume_planning on a running task clears its planner recovery state and
// leaves it running, unpaused.
func TestResumePlanningRunningTask(t *testing.T) {
	m, s, task, token := plannerControlServer(t)
	seedNeedsAttention(t, task)

	code, body := controlRequest(t, s, token, task.ID, `{"action":"resume_planning"}`)
	if code != 200 || body["status"] != "running" || body["paused"] != false || body["queued"] != false {
		t.Fatalf("resume_planning: %d %v, want 200 with status running", code, body)
	}
	if n := planningRows(t, m, task); n != 0 {
		t.Fatalf("planner_progress rows=%d after resume_planning, want 0", n)
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.Paused || lifecycle.Status != "running" {
		t.Fatalf("lifecycle=%+v, want running and unpaused", lifecycle)
	}
}

// resume_planning on a paused task is the full resume: the pause is lifted,
// the recovery state cleared, and the result is the one resume returns.
func TestResumePlanningPausedTaskTakesFullResume(t *testing.T) {
	m, s, task, token := plannerControlServer(t)
	pause := func() {
		t.Helper()
		if code, body := controlRequest(t, s, token, task.ID, `{"action":"pause"}`); code != 200 || body["paused"] != true {
			t.Fatalf("pause: %d %v", code, body)
		}
	}

	pause()
	seedNeedsAttention(t, task)
	code, viaPlanning := controlRequest(t, s, token, task.ID, `{"action":"resume_planning"}`)
	if code != 200 {
		t.Fatalf("resume_planning on a paused task: %d %v, want 200", code, viaPlanning)
	}
	if n := planningRows(t, m, task); n != 0 {
		t.Fatalf("planner_progress rows=%d after resume_planning, want 0", n)
	}
	if task.lifecycleSnapshot().Paused || s.engine.IsPaused(task.ID) {
		t.Fatalf("task still paused after resume_planning: %+v", task.lifecycleSnapshot())
	}

	pause()
	code, viaResume := controlRequest(t, s, token, task.ID, `{"action":"resume"}`)
	if code != 200 || viaPlanning["status"] != viaResume["status"] || viaPlanning["queued"] != viaResume["queued"] ||
		viaPlanning["paused"] != viaResume["paused"] {
		t.Fatalf("resume_planning=%v, resume=%d %v; want the same result", viaPlanning, code, viaResume)
	}
}

// A terminal task no longer plans: resume_planning is refused and the state kept.
func TestResumePlanningTerminalTaskConflict(t *testing.T) {
	m, s, task, token := plannerControlServer(t)
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	seedNeedsAttention(t, task)

	if code, body := controlRequest(t, s, token, task.ID, `{"action":"resume_planning"}`); code != 409 {
		t.Fatalf("resume_planning on a terminal task: %d %v, want 409", code, body)
	}
	if n := planningRows(t, m, task); n != 1 {
		t.Fatalf("planner_progress rows=%d after a refused resume_planning, want 1", n)
	}
}

// An automatic Resume (pause compensation, queue admission) does not clear
// needs_attention; only an operator resume does.
func TestResumeKeepsNeedsAttention(t *testing.T) {
	m, _, task, _ := plannerControlServer(t)
	seedNeedsAttention(t, task)
	s := &Server{engine: NewEngine(m)}
	s.engine.Resume(task)
	if n := planningRows(t, m, task); n != 1 {
		t.Fatalf("automatic resume cleared the recovery state: rows=%d", n)
	}
}

// The batch control endpoint keeps accepting only pause and resume.
func TestBatchControlRefusesResumePlanning(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/control/batch", strings.NewReader(`{"task_ids":["1"],"action":"resume_planning"}`))
	rec := httptest.NewRecorder()
	s.controlTasksBatch(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "action must be pause|resume") {
		t.Fatalf("batch resume_planning: %d %s, want 400", rec.Code, rec.Body.String())
	}
}

func TestPlannerProgressEngineRestartAndResume(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	provider := &plannerLoopProvider{}
	provider.response = func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return planningLoopText("No step generated."), "end_turn", nil
	}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixturePlanningWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	snap, err := task.Store.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err = task.Store.SavePlanningProgress(t.Context(), snap, "stalled", "persisted empty rounds", nil); err != nil {
			t.Fatal(err)
		}
	}
	e.Run(t.Context(), task)
	time.Sleep(150 * time.Millisecond)
	if provider.calls.Load() != 0 {
		t.Fatal("restart ignored durable stalled state")
	}
	e.Resume(task) // an operator resume: lift the pause, then clear the recovery state
	e.ResumePlanning(task)
	waitPlanning(t, 5*time.Second, func() bool { return provider.calls.Load() >= 1 })
	e.StopTask(task.ID)
}

func TestPlannerProgressEngineRecoveryDeadline(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	provider := &plannerLoopProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return planningLoopTool("add_intent", map[string]any{"summary": "Perform the supplied offline comparison"}), "tool_use", nil
		}
		return planningLoopText("queued"), "end_turn", nil
	}}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixturePlanningWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	snap, err := task.Store.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	due := time.Now().Add(100 * time.Millisecond)
	if err = task.Store.SavePlanningProgress(t.Context(), snap, "stalled", "retry due shortly", &due); err != nil {
		t.Fatal(err)
	}
	e.Run(t.Context(), task)
	waitPlanning(t, 5*time.Second, func() bool {
		snap, err := task.Store.PlanningSnapshot(t.Context())
		return err == nil && snap.Done == 1
	})
	e.StopTask(task.ID)
}

// Resume clears the recovery state and nudges a round. When it lands while a
// failing round is still running, that round's failure is saved after the
// reset; the engine must clear it again, or the operator's Resume is lost and
// the task stays running with no planning.
func TestPlannerProgressResumeDuringFailingRound(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	provider := &plannerLoopProvider{}
	provider.response = func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		switch call {
		case 1:
			e.Resume(task) // the operator presses Resume while this round runs
			e.ResumePlanning(task)
			return planningLoopText("Request refused."), "content_filter", nil
		case 2:
			return planningLoopTool("add_intent", map[string]any{"summary": "Compare supplied fixture A=2 and B=3 offline"}), "tool_use", nil
		default:
			return planningLoopText("queued"), "end_turn", nil
		}
	}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixturePlanningWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	waitPlanning(t, 5*time.Second, func() bool { return provider.calls.Load() >= 2 })
	e.StopTask(task.ID)
}

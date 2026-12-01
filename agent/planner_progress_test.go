package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Empty-round recovery uses the real Planner and tool handlers; only the
// provider response is scripted. Needs PostgreSQL; skipped without it.

type plannerProgressProvider struct {
	calls    int
	response func(int, llm.CompletionRequest) (llm.Message, string, error)
}

func (p *plannerProgressProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	m, stop, err := p.response(p.calls, req)
	return m, stop, llm.Usage{}, err
}

func (p *plannerProgressProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, context.Canceled) }
}

func plannerProgressText(s string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: s}}}
}

func plannerProgressTool(name string, input any) llm.Message {
	raw, _ := json.Marshal(input)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "progress-call", Name: name, Input: raw}}}
}

func plannerProgressFixture(t *testing.T, provider *plannerProgressProvider) (*Planner, *db.ExplorationStore, int64) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("Offline planning regression: use only supplied fixture facts; no network or command execution.", "Produce the missing comparison from supplied fixture facts", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	if _, err = s.AddGoal(map[string]any{"text": "Produce the missing comparison from supplied fixture facts"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	p := NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	return p, s, task.ID
}

func TestPlannerProgressRejectsSilentEmptyRound(t *testing.T) {
	provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return plannerProgressText("I have planned the next steps."), "end_turn", nil
	}}
	p, s, id := plannerProgressFixture(t, provider)
	met, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison", nil, nil, nil)
	active, queryErr := s.HasRunnableOrRunningIntent()
	if queryErr != nil {
		t.Fatal(queryErr)
	}
	t.Logf("observed: met=%v active=%v provider_calls=%d error=%v", met, active, provider.calls, err)
	if met || active || err == nil {
		t.Fatal("unmet goal and empty queue must not be reported as a successful planning round")
	}
	state, stateErr := s.PlanningProgress(t.Context())
	if stateErr != nil || state.State != "stalled" || state.NextCheck == nil {
		t.Fatalf("state=%+v err=%v, want stalled with a recheck", state, stateErr)
	}
}

func TestPlannerProgressRecoversAndPersistsRealIntent(t *testing.T) {
	sawRecovery := false
	provider := &plannerProgressProvider{response: func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return plannerProgressText("I will handle it later."), "end_turn", nil
		}
		if call == 2 {
			raw, _ := json.Marshal(req)
			sawRecovery = strings.Contains(string(raw), "previous round left no executable work")
			return plannerProgressTool("add_intent", map[string]any{"summary": "Compare the two supplied fixture observations and record missing fields"}), "tool_use", nil
		}
		return plannerProgressText("The comparison is queued."), "end_turn", nil
	}}
	p, s, id := plannerProgressFixture(t, provider)
	met, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison", nil, nil, nil)
	if err != nil || met || !sawRecovery {
		t.Fatalf("met=%v recovery=%v err=%v", met, sawRecovery, err)
	}
	ready, err := s.ReadyFrontier(10)
	if err != nil || len(ready) != 1 {
		t.Fatalf("ready=%v err=%v", ready, err)
	}
	if won, err := s.ClaimIntent(ready[0].ID, "regression-worker"); err != nil || !won {
		t.Fatalf("claim=%v err=%v", won, err)
	}
	if err := s.SetIntentState(ready[0].ID, "done"); err != nil {
		t.Fatal(err)
	}
	open, err := s.HasOpenGoal()
	if err != nil || !open {
		t.Fatal("dispatch must not complete the goal", err)
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State != "active" {
		t.Fatal(state, err)
	}
}

func TestPlannerProgressExistingWorkDoesNotDuplicate(t *testing.T) {
	for _, state := range []string{"open", "running"} {
		t.Run(state, func(t *testing.T) {
			provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
				return plannerProgressText("Existing work is advancing the goal."), "end_turn", nil
			}}
			p, s, id := plannerProgressFixture(t, provider)
			intent, err := s.AddIntent(map[string]any{"summary": "existing comparison"}, 0, nil, "fixture")
			if err != nil {
				t.Fatal(err)
			}
			if state == "running" {
				if _, err = s.ClaimIntent(intent, "existing-worker"); err != nil {
					t.Fatal(err)
				}
			}
			met, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
			if err != nil || met || provider.calls != 1 {
				t.Fatalf("met=%v calls=%d err=%v", met, provider.calls, err)
			}
		})
	}
}

func TestPlannerProgressWaitReferencesAndRecovery(t *testing.T) {
	for _, kind := range []string{"future", "paused", "blocked_fact", "invented", "exhausted", "malformed_schedule"} {
		t.Run(kind, func(t *testing.T) {
			var ref int64
			provider := &plannerProgressProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
				if call == 1 {
					return plannerProgressTool("report_planning_wait", map[string]any{"prerequisite_ids": []int64{ref}, "reason": "All remaining comparison work needs this existing prerequisite"}), "tool_use", nil
				}
				return plannerProgressText("Waiting for that prerequisite."), "end_turn", nil
			}}
			p, s, id := plannerProgressFixture(t, provider)
			var err error
			switch kind {
			case "future":
				ref, err = s.AddIntent(map[string]any{"summary": "scheduled fixture observation", "not_before": time.Now().Add(time.Hour).Format(time.RFC3339)}, 0, nil, "fixture")
			case "paused", "exhausted":
				ref, err = s.AddIntent(map[string]any{"summary": "existing fixture"}, 0, nil, "fixture")
				if err == nil {
					err = s.SetIntentState(ref, kind)
				}
			case "blocked_fact":
				ref, err = s.AddNode("fact", map[string]any{"summary": "Fixture B unavailable", "outcome": "blocked", "evidence": "fixture log: no B supplied", "revisit_condition": "operator provides fixture B"}, 0, "confirmed", "fixture", nil)
			case "invented":
				ref = 9223372036854770000
			case "malformed_schedule":
				ref, err = s.AddIntent(map[string]any{"summary": "bad imported schedule", "not_before": time.Now().Add(time.Hour).Format(time.RFC3339)}, 0, nil, "fixture")
				if err == nil {
					d := testDB(t)
					_, err = d.Exec(`UPDATE exploration_nodes SET payload=payload||'{"not_before":"bad","not_before_unix":"bad"}'::jsonb WHERE id=$1`, ref)
					d.Close()
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			met, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
			valid := kind == "future" || kind == "paused" || kind == "blocked_fact"
			progress, queryErr := s.PlanningProgress(t.Context())
			if queryErr != nil {
				t.Fatal(queryErr)
			}
			if met || (valid && (err != nil || progress.State != "waiting" || provider.calls != 2)) || (!valid && (err == nil || progress.State != "stalled")) {
				t.Fatalf("met=%v calls=%d state=%+v err=%v", met, provider.calls, progress, err)
			}
			if valid {
				allowed, err := s.PlanningAllowed(t.Context(), time.Now())
				if err != nil || allowed {
					t.Fatalf("wait was not held: %v %v", allowed, err)
				}
			}
		})
	}
}

func TestPlannerProgressBoundedAcrossRoundsAndNewEvidence(t *testing.T) {
	provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return plannerProgressText("No concrete next step."), "end_turn", nil
	}}
	p, s, id := plannerProgressFixture(t, provider)
	for range 3 {
		if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err == nil {
			t.Fatal("accepted empty round")
		}
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State != "needs_attention" || state.Failures != 3 || provider.calls != 6 {
		t.Fatal(state, provider.calls, err)
	}
	allowed, err := s.PlanningAllowed(t.Context(), time.Now().Add(24*time.Hour))
	if err != nil || allowed {
		t.Fatal("unchanged empty rounds must stop consuming model calls", allowed, err)
	}
	if _, err = s.AddNode("hint", map[string]any{"text": "Compare newly supplied fixture C"}, 0, "active", "user", nil); err != nil {
		t.Fatal(err)
	}
	allowed, err = s.PlanningAllowed(t.Context(), time.Now())
	if err != nil || !allowed {
		t.Fatal("new user input must restore planning", allowed, err)
	}
	if err = s.ResetPlanningProgress(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, err = s.PlanningProgress(t.Context())
	if err != nil || state.State != "" {
		t.Fatal(state, err)
	}
}

func TestPlannerProgressRefusalNotRetried(t *testing.T) {
	provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return plannerProgressText("Request refused."), "content_filter", nil
	}}
	p, s, id := plannerProgressFixture(t, provider)
	_, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
	if err == nil || provider.calls != 1 {
		t.Fatal("provider refusal retried", provider.calls, err)
	}
	state, e := s.PlanningProgress(t.Context())
	if e != nil || state.State != "needs_attention" {
		t.Fatal(state, e)
	}
}

func TestPlannerProgressCancellationDoesNotRetryOrBlock(t *testing.T) {
	provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", context.Canceled
	}}
	p, s, id := plannerProgressFixture(t, provider)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := p.Plan(ctx, id, nil, s, "comparison", nil, nil, nil)
	if !errors.Is(err, context.Canceled) || provider.calls != 0 {
		t.Fatal(provider.calls, err)
	}
	state, e := s.PlanningProgress(t.Context())
	if e != nil || state.State != "" {
		t.Fatal(state, e)
	}
}

type plannerProgressDeadlineProvider struct{ calls int }

func (p *plannerProgressDeadlineProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func (p *plannerProgressDeadlineProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) { y(llm.StreamEvent{}, context.Canceled) }
}

func TestPlannerProgressRoundTimeoutSchedulesRecovery(t *testing.T) {
	stub := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return plannerProgressText("unused"), "end_turn", nil
	}}
	p, s, id := plannerProgressFixture(t, stub)
	deadlineProvider := &plannerProgressDeadlineProvider{}
	p.prov = deadlineProvider
	p.SetRunTimeout(100 * time.Millisecond)
	p.settlementGrace = 50 * time.Millisecond
	_, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
	if err == nil || deadlineProvider.calls != 1 {
		t.Fatalf("calls=%d err=%v, want one bounded round", deadlineProvider.calls, err)
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State == "" || state.NextCheck == nil {
		t.Fatalf("state=%+v err=%v, want a persisted recheck after the timeout", state, err)
	}
}

func TestPlannerProgressToolFailureIsNotDispatch(t *testing.T) {
	sawFailure := false
	provider := &plannerProgressProvider{response: func(call int, r llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return plannerProgressTool("add_intent", map[string]any{"intents": []any{map[string]any{"summary": ""}}}), "tool_use", nil
		}
		if call == 3 {
			raw, _ := json.Marshal(r)
			sawFailure = strings.Contains(string(raw), "summary must not be empty")
			return plannerProgressTool("add_intent", map[string]any{"summary": "Compare supplied records and record the missing evidence fields"}), "tool_use", nil
		}
		return plannerProgressText("Planning response ended."), "end_turn", nil
	}}
	p, s, id := plannerProgressFixture(t, provider)
	met, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
	n, e := s.CountReadyIntents()
	if err != nil || e != nil || met || n != 1 || !sawFailure {
		t.Fatal(met, n, sawFailure, err, e)
	}
}

// A retry is a planner round: when the engine's budget gate says another round
// cannot start, the immediate recovery does not consume another provider call;
// the persisted stalled state holds it.
func TestPlannerProgressRetryRespectsBudgetGate(t *testing.T) {
	provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return plannerProgressText("No concrete next step."), "end_turn", nil
	}}
	p, s, id := plannerProgressFixture(t, provider)
	p.SetBudgetGate(func() bool { return true })
	_, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
	if err == nil || provider.calls != 1 {
		t.Fatalf("calls=%d err=%v, want one call when the retry is unaffordable", provider.calls, err)
	}
	state, stateErr := s.PlanningProgress(t.Context())
	if stateErr != nil || state.State != "stalled" || state.NextCheck == nil {
		t.Fatalf("state=%+v err=%v", state, stateErr)
	}
}

func TestPlannerProgressPausedWorkVisibleBeyondRecentWindow(t *testing.T) {
	provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return plannerProgressText("unused"), "end_turn", nil
	}}
	_, s, _ := plannerProgressFixture(t, provider)
	paused, err := s.AddIntent(map[string]any{"summary": "human-paused direction"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetIntentState(paused, "paused"); err != nil {
		t.Fatal(err)
	}
	for range 305 {
		id, err := s.AddIntent(map[string]any{"summary": "unrelated terminal direction"}, 0, nil, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		if err = s.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	overview := NewToolSet(s, "planner").graphOverviewData()
	data, err := json.Marshal(overview["paused_intents"])
	if err != nil {
		t.Fatal(err)
	}
	if overview["paused_intents_total"] != 1 || !strings.Contains(string(data), "human-paused direction") {
		t.Fatalf("paused work hidden: %v", overview["paused_intents"])
	}
}

// Planner-written nodes do not re-arm the breaker; a worker's fact reopens it.
func TestPlannerProgressPlannerWritesDoNotRearmBreaker(t *testing.T) {
	var s *db.ExplorationStore
	provider := &plannerProgressProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if _, err := s.AddNode("fact", map[string]any{"summary": "planner note", "n": call}, 0, "confirmed", "planner", nil); err != nil {
			return llm.Message{}, "", err
		}
		if _, err := s.AddNode("hint", map[string]any{"text": "planner hint"}, 0, "active", "planner", nil); err != nil {
			return llm.Message{}, "", err
		}
		return plannerProgressText("No concrete next step."), "end_turn", nil
	}}
	p, store, id := plannerProgressFixture(t, provider)
	s = store
	rounds := 0
	for now := time.Now(); rounds < 20; now = now.Add(time.Hour) {
		allowed, err := s.PlanningAllowed(t.Context(), now)
		if err != nil {
			t.Fatal(err)
		}
		if !allowed {
			break
		}
		rounds++
		if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err == nil {
			t.Fatal("accepted empty round")
		}
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rounds != db.MaxPlanningFailures || state.State != "needs_attention" {
		t.Fatalf("rounds=%d state=%+v: planner writes re-armed the breaker", rounds, state)
	}
	if _, err := s.AddNode("fact", map[string]any{"summary": "worker observed fixture C"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	if allowed, err := s.PlanningAllowed(t.Context(), time.Now()); err != nil || !allowed {
		t.Fatalf("worker input did not reopen planning: %v %v", allowed, err)
	}
}

// A persistent provider error is a failed round like an empty one: the retry
// budget is bounded and the waits grow 30 s, 5 min, then 30 min.
func TestPlannerProgressPersistentProviderErrorIsBounded(t *testing.T) {
	provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", errors.New("synthetic provider outage: HTTP 503")
	}}
	p, s, id := plannerProgressFixture(t, provider)
	rounds := 0
	var waits []time.Duration
	for rounds < 20 {
		rounds++
		start := time.Now()
		if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err == nil {
			t.Fatal("a provider error was reported as a successful round")
		}
		state, err := s.PlanningProgress(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if rounds > db.MaxPlanningFailures {
			break
		}
		wait, ok := db.PlanningRetryDelay(rounds)
		if !ok {
			t.Fatalf("round %d: no retry delay", rounds)
		}
		if state.State != "retrying" || state.Failures != rounds || state.NextCheck == nil ||
			state.NextCheck.Before(start.Add(wait-time.Microsecond)) || state.NextCheck.After(time.Now().Add(wait+time.Microsecond)) {
			t.Fatalf("round %d: state=%+v, want retrying with next_check +%v", rounds, state, wait)
		}
		waits = append(waits, wait)
	}
	if provider.calls != rounds {
		t.Fatalf("provider calls=%d, want %d (one bounded attempt per round)", provider.calls, rounds)
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State != "needs_attention" || state.NextCheck != nil || rounds != db.MaxPlanningFailures+1 {
		t.Fatalf("rounds=%d waits=%v state=%+v err=%v, want needs_attention after the last wait", rounds, waits, state, err)
	}
	if allowed, err := s.PlanningAllowed(t.Context(), time.Now().Add(24*time.Hour)); err != nil || allowed {
		t.Fatalf("persistent failure kept consuming provider calls: allowed=%v err=%v", allowed, err)
	}
}

// Input that arrives while a failing round runs (a goal edit, an operator hint,
// a Resume that clears the state) must not be absorbed into that round's
// failure: the failure is recorded against the input the round was given, so the
// new input still reopens planning afterwards.
func TestPlannerProgressInputDuringFailingRoundReopens(t *testing.T) {
	for _, kind := range []string{"goal_edit", "hint"} {
		t.Run(kind, func(t *testing.T) {
			var s *db.ExplorationStore
			var goalID int64
			provider := &plannerProgressProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
				if call == 1 {
					var err error
					switch kind {
					case "goal_edit":
						err = s.UpdateGoalPayload(goalID, "Produce the comparison and also fixture C", "")
					case "hint":
						_, err = s.AddNode("hint", map[string]any{"text": "Operator: fixture C is now supplied"}, 0, "active", "human", nil)
					}
					if err == nil {
						err = s.ResetPlanningProgress(t.Context())
					}
					if err != nil {
						return llm.Message{}, "", err
					}
				}
				return plannerProgressText("Request refused."), "content_filter", nil
			}}
			p, store, id := plannerProgressFixture(t, provider)
			s = store
			goals, err := s.ListByKind(db.KindGoal, 10)
			if err != nil || len(goals) != 1 {
				t.Fatalf("goals=%v err=%v", goals, err)
			}
			goalID = goals[0].ID
			if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err == nil {
				t.Fatal("refused round reported success")
			}
			state, err := s.PlanningProgress(t.Context())
			if err != nil || state.State != "needs_attention" || state.NextCheck != nil {
				t.Fatalf("state=%+v err=%v", state, err)
			}
			allowed, err := s.PlanningAllowed(t.Context(), time.Now().Add(24*time.Hour))
			if err != nil || !allowed {
				t.Fatalf("the %s made during the failing round was absorbed into its failure: allowed=%v err=%v", kind, allowed, err)
			}
		})
	}
}

// A task without open goals keeps the goalless/direct-inject behavior: an empty
// round is not a failure and writes no recovery state.
func TestPlannerProgressGoallessRoundIsNotStalled(t *testing.T) {
	provider := &plannerProgressProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return plannerProgressText("Nothing to plan."), "end_turn", nil
	}}
	p, s, id := plannerProgressFixture(t, provider)
	goals, err := s.ListByKind(db.KindGoal, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range goals {
		if err := s.SetNodeState(g.ID, "met"); err != nil {
			t.Fatal(err)
		}
	}
	met, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil)
	if err != nil || met {
		t.Fatalf("met=%v err=%v, want a quiet goalless round", met, err)
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State != "" {
		t.Fatalf("goalless round wrote recovery state: %+v %v", state, err)
	}
}

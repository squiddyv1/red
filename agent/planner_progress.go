package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// Empty-round recovery (#676): a planning round that produces no dispatchable
// work is not a successful round. Plan validates the resulting queue, not the
// model's final text: one immediate recovery is allowed, later bounded recovery
// cycles are scheduled by the engine from the persisted planner_progress row.

type planningWait struct {
	IDs    []int64 `json:"prerequisite_ids"`
	Reason string  `json:"reason"`
}
type planningOutcome struct {
	mu   sync.Mutex
	wait *planningWait
}

func (o *planningOutcome) set(w planningWait) { o.mu.Lock(); defer o.mu.Unlock(); o.wait = &w }
func (o *planningOutcome) get() *planningWait { o.mu.Lock(); defer o.mu.Unlock(); return o.wait }

// PlanningNoProgressError reports a round that left an unmet goal without any
// dispatchable or running work and without a valid wait declaration.
type PlanningNoProgressError struct {
	Detail    string
	Retryable bool
}

func (e *PlanningNoProgressError) Error() string {
	return "planning made no dispatchable progress: " + e.Detail
}

// planningProvider observes explicit provider refusal flags, without
// interpreting natural-language refusal text or retrying it on another provider.
type planningProvider struct {
	llm.Provider
	refused atomic.Bool
}

func (p *planningProvider) observe(stop string) {
	if stop == "refusal" || stop == "content_filter" {
		p.refused.Store(true)
	}
}

func (p *planningProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m, s, u, e := p.Provider.Complete(ctx, req)
	p.observe(s)
	return m, s, u, e
}

func (p *planningProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for ev, err := range p.Provider.Stream(ctx, req) {
			p.observe(ev.StopReason)
			if !yield(ev, err) {
				return
			}
		}
	}
}

// reportPlanningWait records a validated wait: every remaining useful step
// depends on an existing prerequisite the planner cited. It never proves a goal.
func (t *ToolSet) reportPlanningWait() actool.CoreTool {
	return t.writeExpTool("report_planning_wait", "When no ready or running work remains, report why ALL remaining useful steps depend on specific existing prerequisites. Cite same-task delayed/paused/blocked intents, or confirmed blocked facts with evidence and revisit_condition. This records a wait only, never goal completion; ordinary prose is insufficient.", obj(map[string]any{
		"prerequisite_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "minItems": 1, "maxItems": 32},
		"reason":           str("Explain which unmet goal needs each cited prerequisite and why no independent authorized step can run now."),
	}, "prerequisite_ids", "reason"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var w planningWait
		if err := json.Unmarshal(in, &w); err != nil {
			return actool.Errorf("invalid waiting declaration"), nil
		}
		if _, err := t.ts.ValidatePlanningWait(ctx, w.IDs, w.Reason, time.Now()); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		t.planningOutcome.set(w)
		return actool.Text("Prerequisites validated. Waiting will be rechecked when this round ends; the task remains unfinished."), nil
	})
}

// Plan runs one planning round with empty-round recovery. ts == nil keeps the
// direct/goalless callers on the raw round. One immediate recovery runs inside
// this call; the engine schedules later bounded recovery cycles.
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, hooks harness.HookRunner, emit func(db.Activity)) (met bool, reason string, err error) {
	// Run budget (off by default, see budget.go): the round meter rides on ctx.
	// Fold this round into the task's per-round estimate when it ends (normal
	// rounds only; the forced wrap-up never skews the estimate).
	budgetRound := budgetRoundFrom(ctx)
	if budgetRound.Meter != nil {
		defer budgetRound.Meter.Finish()
	}
	if ts == nil {
		return p.planOnce(ctx, taskID, as, ts, goal, triggers, hooks, emit)
	}
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Once per Plan, not on an internal retry.
	p.compactor.OnPlannerRound(ctx, ts)
	if taskClockFrom(ctx).Final || budgetRound.WrapUp {
		// The task endgame / budget wrap-up deliberately produces no new intents:
		// it is not an empty round to recover from.
		return p.planOnce(ctx, taskID, as, ts, goal, triggers, hooks, emit)
	}
	parentCtx := ctx
	if p.runTimeout > 0 {
		var cancel context.CancelFunc
		grace := p.settlementGrace
		if grace <= 0 {
			grace = 2 * time.Minute
		}
		ctx, cancel = context.WithTimeout(ctx, p.runTimeout+grace)
		defer cancel()
	}
	// A failed round is recorded against the input it was given. Input that
	// arrives while it runs (a goal edit, a hint, a worker fact) then differs
	// from the recorded fingerprint and reopens planning, instead of being
	// absorbed into the failure.
	start, err := ts.PlanningSnapshot(ctx)
	if err != nil {
		return false, "", err
	}
	for attempt := 0; attempt < 2; attempt++ {
		var attemptMet bool
		attemptMet, reason, err = p.planOnce(ctx, taskID, as, ts, goal, triggers, hooks, emit)
		if parentCtx.Err() != nil {
			return false, reason, parentCtx.Err()
		}
		if err == nil || attemptMet {
			return attemptMet, reason, err
		}
		if ctx.Err() != nil {
			err = ctx.Err()
			break
		}
		var empty *PlanningNoProgressError
		if !errors.As(err, &empty) || !empty.Retryable || attempt == 1 {
			break
		}
		// A retry is a planner round: the engine's budget gate decides whether
		// another one may start at all.
		if p.planBlocked != nil && p.planBlocked() {
			break
		}
		if emit != nil {
			emit(db.Activity{Worker: "planner", Kind: "text", IsError: true, Summary: "Empty planning round detected; retrying once with the observed queue and tool failures", Detail: err.Error()})
		}
		triggers = append(append([]TriggerEvent(nil), triggers...), TriggerEvent{Kind: "planning_recovery", Detail: err.Error()})
	}
	if parentCtx.Err() != nil {
		return false, reason, parentCtx.Err()
	}
	// A per-round timeout is recoverable; a human/task cancellation is not.
	// Use the still-live task context to persist the failed round before exit.
	if ctx.Err() != nil {
		ctx = parentCtx
	}
	snap, queryErr := ts.PlanningSnapshot(ctx)
	if queryErr != nil {
		return false, reason, errors.Join(err, queryErr)
	}
	// A worker/human may have supplied runnable work just after the last check.
	if snap.Ready > 0 || snap.Running > 0 {
		var empty *PlanningNoProgressError
		if errors.As(err, &empty) && empty.Retryable {
			return false, "work became available", ts.SavePlanningProgress(ctx, snap, "active", "Work became available after the empty-round check", nil)
		}
		return false, reason, err // Do not hide provider/storage errors because unrelated work exists.
	}
	now := time.Now()
	state := "retrying"
	next := now.Add(30 * time.Second)
	var nextPtr *time.Time = &next
	var empty *PlanningNoProgressError
	if errors.As(err, &empty) {
		state = "stalled"
		if !empty.Retryable {
			state = "needs_attention"
			nextPtr = nil
		}
	}
	snap.Fingerprint = start.Fingerprint
	var saveErr error
	if state == "retrying" {
		// A provider, storage or timeout error: the store schedules the backoff
		// from the failures already recorded, then needs_attention.
		saveErr = ts.RecordPlanningRetry(ctx, snap, err.Error(), now)
	} else {
		saveErr = ts.SavePlanningProgress(ctx, snap, state, err.Error(), nextPtr)
	}
	if saveErr != nil {
		return false, reason, errors.Join(err, saveErr)
	}
	if emit != nil {
		progress, readErr := ts.PlanningProgress(ctx)
		if readErr != nil {
			return false, reason, errors.Join(err, readErr)
		}
		raw, _ := json.Marshal(progress)
		emit(db.Activity{Worker: "planner", Kind: "text", IsError: true, Summary: "Planning " + progress.State + ": goal unfinished and no executable work; " + err.Error(), Detail: string(raw)})
	}
	return false, reason, err
}

// checkPlanningProgress validates the resulting queue after one round: an unmet
// open goal with no ready/running work and no worker completion is not progress.
// A validated wait is persisted; otherwise the round is a recoverable (or
// terminal) empty round.
func (p *Planner) checkPlanningProgress(ctx context.Context, ts *db.ExplorationStore, tools *ToolSet, before db.PlanningSnapshot, terminal harness.TerminalReason, refused bool, toolErrors []string) error {
	after, err := ts.PlanningSnapshot(ctx)
	if err != nil {
		return err
	}
	// No open goals: preserve direct/goalless callers without inventing work or declaring completion.
	if after.OpenGoals == 0 {
		return nil
	}
	if after.Ready > 0 || after.Running > 0 || after.Done > before.Done {
		return ts.SavePlanningProgress(ctx, after, "active", "Verified runnable/running work or worker completion", nil)
	}
	if w := tools.planningOutcome.get(); w != nil {
		next, err := ts.ValidatePlanningWait(ctx, w.IDs, w.Reason, time.Now())
		if err == nil {
			return ts.SavePlanningProgress(ctx, after, "waiting", w.Reason, &next)
		}
		toolErrors = append(toolErrors, "waiting declaration became invalid: "+err.Error())
	}
	detail := fmt.Sprintf("open_goals=%d ready=%d running=%d; terminal=%s. No valid wait was registered. Use add_intent for a useful non-duplicate authorized step, or report_planning_wait with existing prerequisite IDs. Do not mark unmet goals complete.", after.OpenGoals, after.Ready, after.Running, terminal)
	if len(toolErrors) > 0 {
		detail += " Tool failures: " + strings.Join(toolErrors, "; ")
	}
	if refused {
		detail = "provider refused the request; do not automatically retry. " + detail
	}
	return &PlanningNoProgressError{Detail: detail, Retryable: !refused && terminal == harness.ReasonCompleted && after.OpenGoals > 0}
}

const planningRoundContract = `
Large-graph planning contract:
- Open goals take precedence over recent met goals. Use list_goals pagination when open_goals_total exceeds the visible list.
- planning_continuations and list_planning_continuations search old checkpoints and blocker facts beyond recent windows. Read node_detail and validate current relevance before continuing; a candidate is not permission to repeat work.
- Round acceptance: when an unmet goal has no ready/running work, dispatch useful authorized non-duplicate work or call report_planning_wait with existing prerequisite IDs. A normal response alone is not progress. Never duplicate paused or scheduled work to satisfy a dispatch count.
- If all remaining steps depend on a real prerequisite, explain why no independent step is available. Waiting never proves completion. Do not mark an unmet goal done to end a round.
- Record incomplete work with checkpoint, and externally blocked work with evidence and revisit_condition. Budget exhaustion is incomplete work, not a negative result. The planner dispatches remaining execution through add_intent.
`

// planningContinuations lists older incomplete checkpoints and evidenced
// blocker facts across the whole graph, beyond the recent overview window.
func (t *ToolSet) planningContinuations(ctx context.Context, before int64, limit int, q string) (map[string]any, error) {
	nodes, total, more, err := t.ts.PlanningContinuations(ctx, before, limit, q)
	if err != nil {
		return nil, err
	}
	entries := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		entries = append(entries, compactPlanningContinuation(n))
	}
	out := map[string]any{"candidates": entries, "total": total, "has_more": more, "instruction": "Older incomplete checkpoints/blockers across the full graph. Read relevant node_detail evidence and check open goals, newer evidence, paused/scheduled/running work before acting. A candidate is not proof that work remains or that waiting is justified. Do not repeat completed work."}
	if more && len(nodes) > 0 {
		out["next_before"] = nodes[len(nodes)-1].ID
	}
	return out, nil
}

func compactPlanningContinuation(n *db.Node) map[string]any {
	m := compactNode(n)
	p := payloadMap(n)
	for _, key := range []string{"outcome", "checkpoint", "revisit_condition", "test_dimension", "supersedes"} {
		if value, ok := p[key]; ok {
			m[key] = value
		}
	}
	for key, limit := range map[string]int{"summary": 200, "checkpoint": 800, "revisit_condition": 400, "test_dimension": 200} {
		if text, ok := m[key].(string); ok && len([]rune(text)) > limit {
			m[key] = string([]rune(text)[:limit]) + "…"
			m["truncated"] = true
		}
	}
	delete(m, "tested_asset_ids")
	return m
}

// planningFocusOverview folds open-goal counts and continuation candidates into
// the planner's overview, so a large graph's older unfinished work stays visible.
func (t *ToolSet) planningFocusOverview(ctx context.Context, out map[string]any) {
	total, open, err := t.ts.PlanningGoalCounts(ctx)
	if err != nil {
		out["goals_count_error"] = "Goal counts unavailable; do not infer completion from the recent window."
	} else {
		out["goals_total"] = total
		out["open_goals_total"] = open
		out["goals_order"] = "open goals first; if open_goals_total exceeds visible open entries, use list_goals with state=open and pagination"
	}
	focus, err := t.planningContinuations(ctx, 0, 10, "")
	if err != nil {
		out["planning_continuations_error"] = "Continuation candidates unavailable; a missing view is not completion."
	} else {
		out["planning_continuations"] = focus
	}
}

func (t *ToolSet) listPlanningContinuations() actool.CoreTool {
	return t.readExpTool("list_planning_continuations", "Find older incomplete checkpoints and evidenced blocker candidates across the entire task graph, including records outside recent windows and folded in digests. Read node_detail before judging relevance; this is not a queue or automatic permission to repeat work.", obj(map[string]any{"before": intp("older-than node ID cursor"), "limit": intp("default 10, maximum 50"), "q": str("optional keyword in full fact metadata, including checkpoint and revisit condition")}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var a struct {
			Before int64
			Limit  int
			Q      string
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			return actool.Errorf("invalid continuation query"), nil
		}
		out, err := t.planningContinuations(ctx, a.Before, a.Limit, a.Q)
		if err != nil {
			return actool.Result{}, err
		}
		return jsonResult(out)
	})
}

func listGoalsSchema() map[string]any {
	return obj(map[string]any{"state": str("optional open or met"), "page": intp("1-based page"), "limit": intp("page size, default 100, max 200")})
}

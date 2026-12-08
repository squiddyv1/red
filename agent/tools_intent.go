package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// --- planner write tools ---

// intentItem is one exploration direction of an add_intent batch/single call.
type intentItem struct {
	NotBefore string            `json:"not_before"`
	Summary   string            `json:"summary"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
}

// addOneIntent creates one intent node, links its upstream lineage, and returns the id.
// Constraint: an intent may anchor only on confirmed knowledge — every parent_id must
// be an existing fact/finding node (cannot attach to other intents/goals/hints). Leave
// parent_ids empty for a top-level brand-new direction; it falls back to the origin
// fact. This enforces at the creation path that "every intent links to a fact node and
// is finding-driven rather than planned out of thin air".
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty")
	}
	// Validate anchors first (before creating the node, so a bad anchor leaves no orphan intent).
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d does not exist in this task or directly related tasks: parent_ids must be ids of existing [fact/finding] nodes; leave parent_ids empty for a top-level brand-new direction", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d is a %q node and cannot anchor an intent: intents can only anchor on confirmed [fact/finding] nodes, not on intents/goals/hints; leave parent_ids empty for a top-level brand-new direction", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// Asset interception: if the assets bound to an intent hit the system's asset
	// interception rules, the intent is forbidden from being dispatched.
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("asset interception check failed: %w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "the assets bound to intent \"%s\" failed the test-scope check; stop testing the related assets:", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if it.NotBefore != "" {
		payload["not_before"] = it.NotBefore
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "Generate [exploration directions] into the frontier and link them into the exploration graph. An intent is an open exploration direction, not a fixed type — describe freely in one summary sentence what to explore/verify/exploit.\n"+
		"★Batch preferred: put multiple new directions filtered in one round into the intents array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as intents (failed items get id=0, details in errors). For a single intent, omit intents and pass the top-level summary.",
		obj(map[string]any{
			"intents":    map[string]any{"type": "array", "description": "[Prefer this] array of exploration directions to add, processed in order. Each element has the same fields as the top-level ones below (summary/asset_ids/parent_ids/priority). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"summary":    str("[single] one sentence describing this exploration direction: what to do + why. Just write the direction clearly; asset ids are not required."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "the [target asset ids] this direction tests/attacks (**pass whenever possible**, 0/1/many; these are asset ids from list_assets, not exploration node ids): which assets (sites/endpoints/parameters/hosts etc.) this direction targets. Whenever the direction revolves around concrete assets, be sure to pass them — it is the structured marker of 'which targets this exploration hits', used for coverage dedup and linking the intent into the asset lineage. Leave empty only for pure global recon with truly no concrete target assets."},
			"not_before": str("Optional RFC3339 time; do not execute this intent before it is due."),
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "upstream anchor ids (optional, 0/1/many): which [confirmed fact/finding] nodes this direction is synthesized from. **Only existing fact/finding node ids may be passed — not intents/goals/hints** — an intent must anchor on confirmed knowledge, finding-driven rather than planned out of thin air. Pass several when multiple facts jointly produce one new intent; leave empty for a top-level brand-new recon direction (it is automatically attached to the task's origin fact)."},
			"priority":   intp("priority 0-10, default 5"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // single mode: top-level summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			run := applyBatch(a.Intents, a.intentItem, t.addOneIntent)

			// A human drops an intent directly via the main agent → if the task is done
			// (the goalless branch with no open goals), pull it back to running so a
			// worker can claim this intent. resumeTask is wired only by the main agent's
			// Chat (SetResumeTask); the planner's ToolSet has nil, so this section is a
			// no-op when the planner itself calls add_intent and doesn't disturb its
			// normal intent production. The intent node is already created above (open),
			// so it won't be misjudged as drained on revival.
			if run.createdAny() && t.resumeTask != nil {
				t.resumeTask()
			}

			return batchIDsText(run, func(id int64) string {
				return fmt.Sprintf("intent created: %d", id)
			})
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "List task goal nodes. With no arguments, returns up to 100 goals with open goals first. For all older/open goals use state=open, page and limit; that paginated form returns goals,total,has_more,next_page.",
		listGoalsSchema(),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				State       string
				Page, Limit int
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid goal query"), nil
			}
			if a.State == "" && a.Page == 0 && a.Limit == 0 {
				g, err := t.ts.PlanningGoals(100)
				if err != nil {
					return actool.Result{}, err
				}
				return jsonResult(g)
			}
			if a.State != "" && a.State != "open" && a.State != "met" {
				return actool.Errorf("state must be open or met"), nil
			}
			if a.Page < 1 {
				a.Page = 1
			}
			if a.Limit <= 0 {
				a.Limit = 100
			}
			if a.Limit > 200 {
				a.Limit = 200
			}
			filter := db.NodeFilter{Kinds: []string{db.KindGoal}}
			if a.State != "" {
				filter.States = []string{a.State}
			}
			goals, total, err := t.ts.NodesPage(filter, a.Page, a.Limit)
			if err != nil {
				return actool.Result{}, err
			}
			more := a.Page*a.Limit < total
			out := map[string]any{"goals": goals, "total": total, "has_more": more}
			if more {
				out["next_page"] = a.Page + 1
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "Call when you judge that a finding/fact proves a goal met: links the evidence node to the goal node and marks the goal met. A fact counts as evidence only when its confidence is observed; an inferred fact is refused and the goal stays open.",
		obj(map[string]any{
			"goal_id":     idp("goal node id"),
			"evidence_id": idp("id of the finding/fact node that proves it"),
			"reason":      str("why this evidence satisfies the goal"),
		}, "goal_id", "evidence_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id and evidence_id are required"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id must be a goal node of this task (related-task goals are read-only)"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id must be a fact/finding node of this task or a directly related task"), nil
			}
			// A fact proves a goal only when it was seen directly (#124, F5): an inferred
			// conclusion, or one without a confidence, is refused and the goal stays open.
			// The confidence is declared by the agent that recorded the fact.
			if evidenceNode.Kind == db.KindFact {
				prov := payloadString(evidenceNode, "provenance")
				if prov == factProvenanceUnverified {
					note := payloadString(evidenceNode, "provenance_note")
					if note == "" {
						note = "its evidence is not tied to a recorded activity"
					}
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d is unverified (%s). Goal %d stays open: prove it with a finding, or with an observed fact whose evidence quotes one tool output verbatim.", ev, note, goal)), nil
				}
				confidence := payloadString(evidenceNode, "confidence")
				if strings.ToLower(strings.TrimSpace(confidence)) != "observed" {
					if confidence == "" {
						confidence = "none"
					}
					return actool.Errorf(fmt.Sprintf("prove_goal refused: fact %d has confidence %q, and a fact proves a goal only when its confidence is \"observed\" (seen directly in tool output). Goal %d stays open: prove it with a finding or with an observed fact.", ev, confidence, goal)), nil
				}
				// Every evidence line of a tied fact must still be in the tool
				// result it is tied to, checked again here so a fact stored
				// before that rule cannot carry free text.
				if rawID, ok := payloadMap(evidenceNode)["provenance_activity_id"].(float64); ok && rawID > 0 {
					quoted, fits := factQuotedLines(payloadString(evidenceNode, "evidence"))
					holds, err := t.ts.ToolResultContainsQuotedLines(int64(rawID), quoted)
					if err != nil {
						return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): fact %d evidence verification unavailable (%v). Goal %d stays open.", ev, err, goal)), nil
					}
					if !fits || len(quoted) == 0 || !holds {
						return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): a line of fact %d's evidence is not in the tool result it is tied to. Goal %d stays open: record a fact whose every evidence line quotes that tool output verbatim.", ev, goal)), nil
					}
				}
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			_ = t.ts.SetNodeState(goal, "met")
			// Each time a goal is marked met, check whether [all goals] of this task are
			// met; if so, automatically judge the task complete (set GoalMet) — no need to
			// rely on the model explicitly calling goal_met.
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("all %d goals are met (last triggered by goal %d)", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met; all goals of this task are met — the task is automatically judged complete", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return t.writeExpTool("goal_met", "[End the entire task immediately] — call only when you are sure [all of the task's goals are truly met and it is complete overall] (note: the task as a [whole]; having met just one goal / one flag / one finding [does not count] — in that case mark that goal with prove_goal). ⚠️ It is NOT for \"ending this planning round\": if there is no new intent to dispatch this round, or you're waiting on worker output, [just end the round — do NOT call this tool] (0 intents is a perfectly normal outcome). Prefer prove_goal to prove goals one by one; goal_met is only a means to skip per-goal proofs and complete the task globally.",
		obj(map[string]any{"reason": str("grounds for completion (must be evidence that the goals are truly met, not a round-ending reason like 'no new directions this round')")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			// goal_met ends the task only when no goal node is open (#124, F5). A task
			// without goal nodes keeps the old behavior.
			goals, err := t.ts.ListByKind(db.KindGoal, 1000)
			if err != nil {
				return actool.Errorf("goal_met refused: the goals of this task could not be read (" + err.Error() + "); the task stays open"), nil
			}
			open := 0
			for _, g := range goals {
				if g.State != "met" {
					open++
				}
			}
			if open > 0 {
				return actool.Errorf(fmt.Sprintf("goal_met refused: %d of %d goals of this task are still open; the task stays open. Prove each one with prove_goal(goal_id, evidence_id, reason): the task completes automatically when its last goal is marked met.", open, len(goals))), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

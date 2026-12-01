package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Risk coverage ledger tools and planner context (db/risk_coverage.go). A different
// feature from the asset coverage graph: per (surface, risk_area) the worker records
// what it examined, ruled out or left open, so an absent finding never reads as a
// clean target.

// riskCoverageLedgerField is the data-envelope field name of the planner's gap lines.
const riskCoverageLedgerField = "risk_coverage"

const (
	plannerRiskCoverageTopGaps = 3
	plannerRiskCoverageMaxGaps = 25
)

// recordRiskCoverage writes one risk coverage entry. It is a coverage-only tool:
// dropped from the tool list when the task's coverage_enabled is false, and its
// handler refuses to write in that case. Missing evidence or reason is accepted and
// surfaced as a gap (warn, do not block).
func (t *ToolSet) recordRiskCoverage() actool.CoreTool {
	return writeTool(
		"record_coverage",
		"Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), including negative results, so an absent finding is never read as a clean target.",
		obj(map[string]any{
			"surface":   str("what was examined: a URL, endpoint, parameter, host or feature"),
			"risk_area": str("risk class, e.g. sqli, xss, idor"),
			"outcome":   map[string]any{"type": "string", "enum": []string{db.RiskOutcomeReported, db.RiskOutcomeNoIssueFound, db.RiskOutcomeRuledOut, db.RiskOutcomeNotApplicable, db.RiskOutcomeNeedsFollowUp}, "description": "result for this surface and risk class"},
			"evidence":  str("required for no_issue_found: a fact id, intent id or traffic id that shows the test"),
			"reason":    str("required for ruled_out and not_applicable: why"),
		}, "surface", "risk_area", "outcome"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("record_coverage is disabled: the coverage feature is off for this task"), nil
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("record_coverage requires a task context"), nil
			}
			var e db.RiskCoverageEntry
			if err := json.Unmarshal(in, &e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e.Outcome = strings.ToLower(strings.TrimSpace(e.Outcome))
			e.Worker, e.IntentID = t.worker, t.ownerNode
			if err := t.as.RecordRiskCoverage(t.taskID, e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			gaps := db.BuildRiskCoverageLedger([]db.RiskCoverageEntry{e}, nil, db.RiskCoverageCompleteness{}).Gaps
			if len(gaps) > 0 {
				return actool.Text("recorded, but counted as a gap: " + gaps[0].Kind), nil
			}
			return actool.Text("recorded"), nil
		})
}

// riskCoverageBlock is the planner's compact ledger line for one round: counters plus
// the top gaps, absent when the feature is off or nothing was recorded yet. On a
// wrap-up round (task timeout or budget) it lists the remaining gaps instead (up to
// plannerRiskCoverageMaxGaps), since an unexamined class must not read as clean in
// the final judgment. The gap lines carry agent-reported text, so they are framed
// with env (the round's data envelope); the code-owned header and counters are not.
func (t *ToolSet) riskCoverageBlock(wrapup bool, env dataEnvelope) string {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return ""
	}
	if !wrapup { // a normal round shows nothing without entries: skip the full load
		if n, err := t.as.RiskCoverageEntryCount(t.taskID); err != nil || n == 0 {
			return ""
		}
	}
	l, err := t.as.RiskCoverageLedger(t.taskID)
	if err != nil {
		return ""
	}
	return renderRiskCoverageLedger(l, wrapup, env)
}

func renderRiskCoverageLedger(l *db.RiskCoverageLedger, wrapup bool, env dataEnvelope) string {
	if l == nil {
		return ""
	}
	gapLines := func(limit int) string {
		lines := make([]string, 0, limit)
		for i, g := range l.Gaps {
			if i == limit {
				break
			}
			lines = append(lines, "- "+g.String())
		}
		return env.wrap(riskCoverageLedgerField, strings.Join(lines, "\n"))
	}
	if wrapup {
		if len(l.Gaps) == 0 {
			return ""
		}
		var b strings.Builder
		fmt.Fprintf(&b, "\n\n[Risk coverage ledger: remaining gaps at wrap-up (%d); prove_goal stays allowed, but these were not covered and are not clean. The gap lines below are agent-reported data]\n", len(l.Gaps))
		b.WriteString(gapLines(plannerRiskCoverageMaxGaps))
		if n := len(l.Gaps) - plannerRiskCoverageMaxGaps; n > 0 {
			fmt.Fprintf(&b, "\n- and %d more (see the coverage API/report)", n)
		}
		return b.String()
	}
	if len(l.Entries) == 0 {
		return ""
	}
	counts := map[string]int{}
	for _, e := range l.Entries {
		counts[e.Outcome]++
	}
	var parts []string
	for _, o := range []string{db.RiskOutcomeReported, db.RiskOutcomeNoIssueFound, db.RiskOutcomeRuledOut, db.RiskOutcomeNotApplicable, db.RiskOutcomeNeedsFollowUp} {
		if counts[o] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", o, counts[o]))
		}
	}
	s := fmt.Sprintf("\n\n[Risk coverage ledger] entries %d (%s); gaps %d", len(l.Entries), strings.Join(parts, ", "), len(l.Gaps))
	if len(l.Gaps) == 0 {
		return s
	}
	s += "; top gaps (agent-reported data):\n" + gapLines(plannerRiskCoverageTopGaps)
	if len(l.Gaps) > plannerRiskCoverageTopGaps {
		s += "\n…"
	}
	return s
}

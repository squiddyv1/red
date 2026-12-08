// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node

	// Quality carries the standalone findings-row data (poe level, verification
	// state, the two attestations, both evidence versions and the reporter-written
	// body) keyed by finding node id, from the report's single quality lookup. The
	// exploration node payload has none of it; without this map every finding would
	// render as an unqualified claim.
	//
	// Three states, deliberately distinct: an empty but non-nil map means the task
	// has no standalone rows (nothing was assessed); a nil map means the lookup
	// failed, which says nothing about the findings themselves; an entry means the
	// row exists. Collapsing failure into absence would turn a database error into a
	// statement about the finding.
	Quality map[int64]db.FindingQuality

	// RiskCoverage is the task's risk coverage ledger (risk classes per surface,
	// examined / ruled out / left open); nil when the task's coverage feature is off.
	RiskCoverage *db.RiskCoverageLedger
}

// reportMaxRiskGaps caps the report's risk coverage gap list; the rest is counted.
const reportMaxRiskGaps = 200

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	Status    string  // triage label mirrored onto the node ("" when never triaged)
	Q         Quality // proof-strength fields grafted from the standalone row
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Status    string `json:"status"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC, Status: p.Status}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// severityRank orders a severity for the report and the exports: critical
// first, then high, medium and low. Anything else (empty, "info", a legacy
// capitalised label or other free text the model wrote) goes after low, as the
// findings list orders it in SQL — a missing map hit must never read as critical.
func severityRank(s string) int {
	if r, ok := sevRank[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r
	}
	return len(sevRank)
}

// findingTriagedAway reports whether a triage label means the finding is not a
// vulnerability of the task: false positive, duplicate or ignored. It is the
// same set the task outcome card leaves out of its confirmed count.
func findingTriagedAway(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored:
		return true
	}
	return false
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	// A finding triaged as false positive, duplicate or ignored is not a
	// vulnerability of this task (the same rule as the task outcome card's
	// confirmed count and goal proof), so the deliverable neither counts nor
	// lists it.
	fs := make([]findingView, 0, len(in.Findings))
	excluded := 0
	for _, n := range in.Findings {
		v := parseFinding(n)
		v.Q = qualityFromRows(n.ID, in.Quality)
		status := v.Status
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(status) == "" {
			status = row.Status
		}
		if findingTriagedAway(status) {
			excluded++
			continue
		}
		fs = append(fs, v)
	}
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(fs))
	if excluded > 0 {
		fmt.Fprintf(&b, "- Left out after triage (false positive, duplicate or ignored): %d\n", excluded)
	}
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) < severityRank(fs[j].Severity) })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			b.WriteString(qualityBullets(f.Q, true)) // honest proof strength, including its gaps
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n%s\n", fencedBlock(f.PoC))
			}
			b.WriteString(qualityNarrative(f.Q)) // why it holds / what failed, only when written
			// The same warning, from the same helper, that the findings export prints: a
			// report written against older evidence is stale on both surfaces or on neither.
			b.WriteString(staleReportNotice(f.Q.ReportStale()))
			b.WriteString(detailedReport(f.Q.Report, "**Detailed report:**"))
		}
	}

	// Risk coverage: what was examined, ruled out or left open per risk class. A
	// class with no entry is unexamined, never clean, so the gaps belong in the
	// deliverable, not only in the UI.
	if c := in.RiskCoverage; c != nil {
		fmt.Fprintf(&b, "## Risk coverage gaps\n\n")
		if c.Completeness != nil {
			fmt.Fprintf(&b, "- **Completeness**: %s. %s\n", c.Completeness.State, c.Completeness.Caveat)
		}
		fmt.Fprintf(&b, "- Ledger entries: %d, open gaps: %d\n", len(c.Entries), len(c.Gaps))
		for i, g := range c.Gaps {
			if i == reportMaxRiskGaps {
				fmt.Fprintf(&b, "- and %d more (see the coverage API)\n", len(c.Gaps)-reportMaxRiskGaps)
				break
			}
			fmt.Fprintf(&b, "- %s\n", g)
		}
		b.WriteString("\n")
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

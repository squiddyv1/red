package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The exported report carries the risk coverage gaps and the completeness caveat;
// nothing is added when the task's coverage feature is off (nil ledger).
func TestMarkdownRiskCoverageGaps(t *testing.T) {
	l := db.BuildRiskCoverageLedger([]db.RiskCoverageEntry{{Surface: "/a", RiskArea: "xss", Outcome: db.RiskOutcomeNeedsFollowUp}},
		[]string{"sqli"}, db.RiskCoverageCompletenessFor("timeout", false, false, true))
	cases := []struct {
		name string
		l    *db.RiskCoverageLedger
		want []string
	}{
		{"ledger", l, []string{"## Risk coverage gaps", "timeout", "Incomplete scan", "open gaps: 2", "- unrecorded_risk_class sqli", "- needs_follow_up /a xss"}},
		{"coverage off", nil, nil},
	}
	for _, c := range cases {
		md := Markdown(Input{Title: "t", RiskCoverage: c.l})
		if c.want == nil && strings.Contains(md, "Risk coverage gaps") {
			t.Fatalf("%s: unexpected risk coverage section", c.name)
		}
		for _, w := range c.want {
			if !strings.Contains(md, w) {
				t.Errorf("%s: missing %q in\n%s", c.name, w, md)
			}
		}
	}
}

// The report lists at most reportMaxRiskGaps gaps, then a count line.
func TestMarkdownRiskCoverageGapsCap(t *testing.T) {
	var entries []db.RiskCoverageEntry
	for i := 0; i < reportMaxRiskGaps+30; i++ {
		entries = append(entries, db.RiskCoverageEntry{Surface: "/p", RiskArea: "xss", Outcome: db.RiskOutcomeNeedsFollowUp})
	}
	md := Markdown(Input{Title: "t", RiskCoverage: db.BuildRiskCoverageLedger(entries, nil, db.RiskCoverageCompleteness{})})
	if n := strings.Count(md, "\n- needs_follow_up /p xss"); n != reportMaxRiskGaps {
		t.Fatalf("listed %d gaps, want %d", n, reportMaxRiskGaps)
	}
	if !strings.Contains(md, "- and 30 more (see the coverage API)") {
		t.Fatalf("missing count line in\n%s", md)
	}
}

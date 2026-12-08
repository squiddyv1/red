package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A finding the operator triaged as false positive, duplicate or ignored is not
// a vulnerability of the task: the report neither counts nor lists it, whether
// the label is read from the node payload or only from the standalone row.
func TestReportExcludesTriagedAwayFindings(t *testing.T) {
	triaged := func(id int64, name, status string) *db.Node {
		n := reportNode(id, "high", name)
		n.Payload = []byte(strings.Replace(string(n.Payload), `{`, `{"status":"`+status+`",`, 1))
		return n
	}
	findings := []*db.Node{
		reportNode(1, "high", "real-idor"),
		triaged(2, "fp-sqli", db.FindingFalsePositive),
		triaged(3, "dup-xss", db.FindingDuplicate),
		reportNode(4, "medium", "ignored-by-row"),
		triaged(5, "fixed-ssrf", db.FindingFixed),
	}
	rows := map[int64]db.FindingQuality{
		4: {FindingMeta: db.FindingMeta{ID: 40, Status: db.FindingIgnored}},
	}
	md := Markdown(Input{Title: "t", Findings: findings, Quality: rows})
	for _, want := range []string{"Confirmed findings: **2**", "real-idor", "fixed-ssrf",
		"Left out after triage (false positive, duplicate or ignored): 3"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	for _, gone := range []string{"fp-sqli", "dup-xss", "ignored-by-row"} {
		if strings.Contains(md, gone) {
			t.Errorf("triaged finding %q is still in the report:\n%s", gone, md)
		}
	}

	// Every finding triaged away: the report says nothing was confirmed.
	md = Markdown(Input{Title: "t", Findings: []*db.Node{triaged(2, "fp-sqli", db.FindingFalsePositive)}})
	if !strings.Contains(md, "Confirmed findings: **0**") || !strings.Contains(md, "_No vulnerabilities confirmed this time._") {
		t.Errorf("all-triaged report still claims findings:\n%s", md)
	}
}

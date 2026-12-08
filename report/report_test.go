package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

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

// pocNode builds a finding node whose evidence PoC is the given text.
func pocNode(id int64, poc string) *db.Node {
	payload, err := json.Marshal(map[string]any{
		"vulnclass": "cwe-79",
		"name":      "poc",
		"severity":  "high",
		"summary":   "s",
		"evidence":  map[string]any{"poc": poc},
	})
	if err != nil {
		panic(err)
	}
	return &db.Node{ID: id, Kind: db.KindFinding, Payload: payload}
}

// Evidence is agent- and target-controlled. A PoC that contains its own ``` line
// must be wrapped in a longer fence, or the fence closes early and the rest of
// the PoC renders as live Markdown (a forged section, a phishing link).
func TestFencedBlockOutgrowsInnerFences(t *testing.T) {
	cases := []struct {
		name string
		poc  string
		want int // backticks in the fence around the PoC
	}{
		{"no backticks", "GET / HTTP/1.1\nHost: example.test", 3},
		{"triple fence inside", "body\n```\n# forged\n```", 4},
		{"five backticks inside", "body\n`````\n# forged", 6},
		{"longest run wins", "`` ```` ``", 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			md := Markdown(Input{Title: "t", Findings: []*db.Node{pocNode(1, tc.poc)}, Quality: map[int64]db.FindingQuality{}})
			i := strings.Index(md, tc.poc)
			if i < 0 {
				t.Fatalf("PoC missing from report:\n%s", md)
			}
			fence := strings.Repeat("`", tc.want) + "\n"
			if before := md[:i]; !strings.HasSuffix(before, fence) {
				t.Errorf("opening fence is not %d backticks:\n%q", tc.want, before[len(before)-20:])
			}
			if after := md[i+len(tc.poc):]; !strings.HasPrefix(after, "\n"+fence) {
				t.Errorf("closing fence is not %d backticks: %q", tc.want, after[:min(len(after), 20)])
			}
		})
	}
}

// Pins the whole rendered report for a PoC holding a fence: the injected heading
// and link stay inside the code block.
func TestReportPoCFenceGolden(t *testing.T) {
	poc := "POST /api/comment HTTP/1.1\nHost: example.test\n\nbody=hi\n```\n# Injected heading\n[click](http://attacker.example)\n```\n\nHTTP/1.1 200 OK"
	md := Markdown(Input{
		Title:       "fence",
		Goal:        "keep the PoC inside its block",
		GeneratedAt: goldenGeneratedAt,
		Findings:    []*db.Node{pocNode(1, poc)},
		Quality:     map[int64]db.FindingQuality{},
	})
	assertGolden(t, "report_poc_fence", md)
}

// Severity is free text from the model. A label outside critical/high/medium/low
// ("info", "informational", a legacy capitalised "High") must not sort ahead of
// critical, as a missing map hit would; everything unknown goes after low.
func TestSortFindingsUnknownSeverityLast(t *testing.T) {
	md := Markdown(Input{Title: "t", Findings: []*db.Node{
		reportNode(1, "info", "banner-disclosure"),
		reportNode(2, "low", "cookie-flag"),
		reportNode(3, "critical", "rce"),
		reportNode(4, "High", "idor"),
		reportNode(5, "", "unrated"),
	}})
	order := []string{"rce", "idor", "cookie-flag", "banner-disclosure", "unrated"}
	last := -1
	for _, name := range order {
		i := strings.Index(md, "] "+name+"\n")
		if i < 0 || i < last {
			t.Fatalf("report order is not %v:\n%s", order, md)
		}
		last = i
	}

	now := time.Now()
	fs := []*db.DBFinding{
		{ID: 1, Name: "banner-disclosure", Severity: "informational", CreatedAt: now},
		{ID: 2, Name: "cookie-flag", Severity: "low", CreatedAt: now},
		{ID: 3, Name: "rce", Severity: "critical", CreatedAt: now},
	}
	sortFindingsForExport(fs)
	if got := []string{fs[0].Name, fs[1].Name, fs[2].Name}; strings.Join(got, ",") != "rce,cookie-flag,banner-disclosure" {
		t.Fatalf("export order = %v, want rce, cookie-flag, banner-disclosure", got)
	}
}

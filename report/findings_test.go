package report

import (
	"encoding/csv"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Golden tests for the findings Markdown exporters. The expected files in
// testdata/ were generated from the pre-refactor implementation, so any byte
// change in FindingsMarkdown/SingleFindingMarkdown fails here.
var updateGolden = flag.Bool("update", false, "rewrite testdata golden files")

var goldenGeneratedAt = time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)

func ptrInt64(v int64) *int64 { return &v }

// findingFull exercises every populated field: multi-line prose, Markdown
// special characters, both traffic bindings with and without a note, and a
// bound evidence snapshot whose URL contains a backtick.
func findingFull() *db.DBFinding {
	return &db.DBFinding{
		ID:                    7,
		TaskID:                ptrInt64(3),
		NodeID:                ptrInt64(11),
		VulnClass:             "sql_injection",
		Name:                  "SQL Injection in /api/login",
		Severity:              "critical",
		Status:                "confirmed",
		Summary:               "The `username` parameter is concatenated into a SQL query.\n\nPayload: ' OR 1=1 --\n| col | val |\n| *bold* | _italic_ | <script>alert(1)</script> |",
		Evidence:              "POST /api/login HTTP/1.1\nHost: example.test\nContent-Type: application/json\n\n{\"username\": \"' OR 1=1 --\"}",
		Report:                "## Technical details\n\nThe handler does **string interpolation**.\n\n1. Step one\n2. Step two\n\n```sql\nSELECT * FROM users WHERE name = '<input>'\n```\n",
		TaskDescription:       "Audit the customer portal\nfocus on authentication endpoints",
		CreatedAt:             time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		EvidenceVersion:       3,
		ReportEvidenceVersion: 3,
		TrafficCount:          2,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:        21,
				FindingID: 7,
				Role:      "exploit",
				Note:      "replay succeeds\nsecond line contains `code`",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "POST",
					URL:    "https://example.test/api/login?q=`x`",
					Status: 200,
				},
			},
			{
				ID:        22,
				FindingID: 7,
				Role:      "baseline",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "GET",
					URL:    "https://example.test/api/login",
					Status: 403,
				},
			},
		},
	}
}

// findingMinimal has only the required primary key: no name, class, severity,
// status, description or sections, and the zero CreatedAt.
func findingMinimal() *db.DBFinding {
	return &db.DBFinding{ID: 1}
}

// findingNameFallback covers name → vulnclass → "Uncategorized", including a
// name that is present but whitespace-only.
func findingNameFallback() []*db.DBFinding {
	return []*db.DBFinding{
		{ID: 2, VulnClass: "xss", Name: "", Severity: "high"},
		{ID: 3, VulnClass: "csrf", Name: "   ", Severity: "medium"},
	}
}

// findingStale has a report written against an older evidence version, so the
// renderer appends the "needs updating" warning.
func findingStale() *db.DBFinding {
	return &db.DBFinding{
		ID:                    9,
		VulnClass:             "ssrf",
		Name:                  "SSRF in image proxy",
		Severity:              "high",
		Status:                "in_progress",
		Summary:               "The proxy fetches arbitrary URLs.",
		Evidence:              "GET /img?url=http://169.254.169.254/ HTTP/1.1",
		Report:                "## Analysis\n\nMetadata endpoint reachable.\n",
		CreatedAt:             time.Date(2025, time.December, 31, 23, 59, 58, 0, time.UTC),
		EvidenceVersion:       2,
		ReportEvidenceVersion: 1,
		TrafficCount:          1,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:        31,
				FindingID: 9,
				Role:      "exploit",
				Note:      "response body\nis not shown",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "GET",
					URL:    "https://example.test/img?url=http://169.254.169.254/",
					Status: 200,
				},
			},
		},
	}
}

// findingBindingsNoReport has traffic bindings but no detailed report, so the
// stale warning must stay absent while the traffic section still renders.
func findingBindingsNoReport() *db.DBFinding {
	return &db.DBFinding{
		ID:                    12,
		VulnClass:             "idor",
		Severity:              "low",
		Status:                "pending",
		Evidence:              "GET /orders/42 HTTP/1.1",
		CreatedAt:             time.Date(2026, time.February, 1, 0, 0, 0, 0, time.UTC),
		EvidenceVersion:       1,
		ReportEvidenceVersion: 0,
		TrafficCount:          1,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:        41,
				FindingID: 12,
				Role:      "baseline",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "GET",
					URL:    "https://example.test/orders/42",
					Status: 200,
				},
			},
		},
	}
}

// findingsSeveral mixes severities (including empty and unknown), names,
// statuses and traffic state, and is deliberately unsorted so the exporters'
// stable severity/time ordering is pinned by the golden.
func findingsSeveral() []*db.DBFinding {
	tie := time.Date(2026, time.February, 2, 2, 2, 2, 0, time.UTC)
	return []*db.DBFinding{
		{
			ID:        101,
			VulnClass: "open_redirect",
			Name:      "",
			Severity:  "critical",
			Status:    "confirmed",
			CreatedAt: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
			Summary:   "",
			Evidence:  "",
		},
		{
			ID:              102,
			VulnClass:       "xss",
			Name:            "Stored *XSS* in `profile`",
			Severity:        "high",
			Status:          "confirmed",
			TaskDescription: "Review profile rendering",
			CreatedAt:       tie,
			Summary:         "Name <b>rendered</b> raw.\nSecond line with | pipe.",
			Report:          "### Notes\n\nA report with trailing whitespace.   \n\n",
		},
		{
			ID:              103,
			VulnClass:       "info_disclosure",
			Name:            "Stack traces",
			Severity:        "medium",
			Status:          "",
			TaskDescription: "",
			CreatedAt:       time.Date(2026, time.February, 3, 4, 5, 6, 0, time.UTC),
		},
		{
			ID:                    104,
			VulnClass:             "ssrf",
			Name:                  "SSRF",
			Severity:              "low",
			Status:                "in_progress",
			CreatedAt:             time.Date(2026, time.February, 4, 4, 5, 6, 0, time.UTC),
			EvidenceVersion:       2,
			ReportEvidenceVersion: 1,
			TrafficCount:          1,
			Report:                "Outdated report.",
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:        51,
					FindingID: 104,
					Role:      "exploit",
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "POST",
						URL:    "https://example.test/fetch",
						Status: 500,
					},
				},
			},
		},
		{
			ID:        105,
			VulnClass: "misconfig",
			Name:      "Verbose errors",
			Severity:  "",
			Status:    "   ",
			CreatedAt: time.Date(2026, time.February, 5, 4, 5, 6, 0, time.UTC),
		},
		{
			ID:        106,
			VulnClass: "weird",
			Name:      "Unknown severity",
			Severity:  "weird",
			Status:    "risk_accepted",
			CreatedAt: tie,
		},
	}
}

func goldenPath(name string) string {
	return filepath.Join("testdata", name+".golden")
}

func assertGolden(t *testing.T, name, got string) {
	t.Helper()
	p := goldenPath(name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v (run with -update to create it)", p, err)
	}
	if got == string(want) {
		return
	}
	gotLines := strings.Split(got, "\n")
	wantLines := strings.Split(string(want), "\n")
	for i := 0; i < len(gotLines) && i < len(wantLines); i++ {
		if gotLines[i] != wantLines[i] {
			t.Fatalf("%s mismatch at line %d:\n got: %q\nwant: %q", p, i+1, gotLines[i], wantLines[i])
		}
	}
	t.Fatalf("%s mismatch: got %d lines, want %d lines", p, len(gotLines), len(wantLines))
}

func TestFindingsMarkdownGolden(t *testing.T) {
	cases := []struct {
		name string
		fs   []*db.DBFinding
	}{
		{"findings_empty", []*db.DBFinding{}},
		{"findings_full", []*db.DBFinding{findingFull()}},
		{"findings_minimal", []*db.DBFinding{findingMinimal()}},
		{"findings_name_fallback", findingNameFallback()},
		{"findings_stale", []*db.DBFinding{findingStale()}},
		{"findings_bindings_no_report", []*db.DBFinding{findingBindingsNoReport()}},
		{"findings_several", findingsSeveral()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertGolden(t, tc.name, FindingsMarkdown(tc.fs, goldenGeneratedAt))
		})
	}

	t.Run("nil_and_empty_slices_match", func(t *testing.T) {
		if a, b := FindingsMarkdown(nil, goldenGeneratedAt), FindingsMarkdown([]*db.DBFinding{}, goldenGeneratedAt); a != b {
			t.Fatalf("nil and empty slices render differently")
		}
	})
}

func TestSingleFindingMarkdownGolden(t *testing.T) {
	cases := []struct {
		name string
		f    *db.DBFinding
	}{
		{"single_full", findingFull()},
		{"single_minimal", findingMinimal()},
		{"single_stale", findingStale()},
		{"single_bindings_no_report", findingBindingsNoReport()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertGolden(t, tc.name, SingleFindingMarkdown(tc.f, goldenGeneratedAt))
		})
	}

	t.Run("single_name_fallback", func(t *testing.T) {
		for i, f := range findingNameFallback() {
			assertGolden(t, "single_name_fallback_"+string(rune('a'+i)), SingleFindingMarkdown(f, goldenGeneratedAt))
		}
	})
}

func TestFindingTitleFallbacks(t *testing.T) {
	cases := []struct {
		name string
		f    *db.DBFinding
		want string
	}{
		{"name wins", &db.DBFinding{Name: "Title", VulnClass: "class"}, "Title"},
		{"class fallback", &db.DBFinding{VulnClass: "class"}, "class"},
		{"whitespace name falls back", &db.DBFinding{Name: "  ", VulnClass: "class"}, "class"},
		{"nothing set", &db.DBFinding{}, "Uncategorized"},
	}
	for _, tc := range cases {
		if got := findingTitle(tc.f); got != tc.want {
			t.Errorf("%s: findingTitle = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Spreadsheet apps evaluate cells starting with = + - @ tab or CR even when the
// CSV writer quoted them; FindingsCSV must neutralize those cells with a leading
// apostrophe while leaving ordinary text untouched.
func TestFindingsCSVNeutralizesFormulaCells(t *testing.T) {
	fs := []*db.DBFinding{
		{
			ID:              1,
			Name:            "=cmd|' /C calc'!A0",
			VulnClass:       "+SUM(A1)",
			Severity:        "high",
			Status:          "confirmed",
			ReportState:     db.FindingReportSubmitted,
			TaskDescription: "@evil",
			CreatedAt:       time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			Summary:         "-2+3",
			TrafficBindings: []db.FindingTrafficBinding{{ID: 1}, {ID: 2}},
		},
		{
			ID:        2,
			Name:      "ordinary",
			VulnClass: "XSS",
			Severity:  "low",
			Status:    "pending",
			Summary:   "plain summary",
			CreatedAt: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		},
	}

	raw := FindingsCSV(fs)
	body := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 {
		t.Fatalf("want header + 2 rows, got %d", len(records))
	}
	header := records[0]
	col := func(name string) int {
		for i, h := range header {
			if h == name {
				return i
			}
		}
		t.Fatalf("missing column %q in %v", name, header)
		return -1
	}
	// Sorted critical→low, so the high row is first and the low row last.
	high, low := records[1], records[2]
	for _, tc := range []struct{ col, want string }{
		{"Name", "'=cmd|' /C calc'!A0"},
		{"Class", "'+SUM(A1)"},
		{"Task", "'@evil"},
		{"Summary", "'-2+3"},
		{"Report Stage", db.FindingReportSubmitted},
	} {
		if got := high[col(tc.col)]; got != tc.want {
			t.Fatalf("%s cell = %q, want %q", tc.col, got, tc.want)
		}
	}
	if got := low[col("Name")]; got != "ordinary" {
		t.Fatalf("ordinary text was altered: %q", got)
	}
	if got := low[col("Summary")]; got != "plain summary" {
		t.Fatalf("plain summary was altered: %q", got)
	}
	if got := low[col("Traffic Evidence IDs")]; got != "" {
		t.Fatalf("empty traffic ids cell = %q", got)
	}
}

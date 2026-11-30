package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// refTruncOutput is the pre-C9 implementation, copied verbatim.
func refTruncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …(truncated; full text via get_worker_output)"
}

// refFirstLine is the pre-C9 implementation, copied verbatim.
func refFirstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

// refClipBody is the pre-C9 implementation, copied verbatim.
func refClipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(empty)"
	}
	const max = 4096
	if len(s) > max {
		return s[:max] + fmt.Sprintf("…(truncated, %d bytes total)", len(s))
	}
	return s
}

// refCompactFactSummary is the pre-C9 summary cap from compactFact.
func refCompactFactSummary(s string) (string, bool) {
	if len([]rune(s)) > factSummaryMax {
		return string([]rune(s)[:factSummaryMax]) + "…", true
	}
	return s, false
}

// refTake is the pre-C9 overviewTextBudget.take body, copied verbatim.
func refTake(b *overviewTextBudget, value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func truncationInputs() []string {
	return []string{
		"",
		"a",
		"abcdef",
		"  padded  ",
		"head\ntail",
		"mixed éé content content",
		"中文测试内容",
		"🔴🟠🟡🔵",
		strings.Repeat("αβ", 100),
		strings.Repeat("a", factSummaryMax-1),
		strings.Repeat("a", factSummaryMax),
		strings.Repeat("a", factSummaryMax+1),
	}
}

func TestTruncOutputMatchesReference(t *testing.T) {
	for _, in := range truncationInputs() {
		rc := utf8.RuneCountInString(in)
		for n := 0; n <= rc+1; n++ {
			got, want := truncOutput(in, n), refTruncOutput(in, n)
			if got != want {
				t.Fatalf("truncOutput(%q, %d) = %q, want %q", in, n, got, want)
			}
		}
	}
}

func TestFirstLineMatchesReference(t *testing.T) {
	for _, in := range truncationInputs() {
		rc := utf8.RuneCountInString(in)
		for max := 0; max <= rc+1; max++ {
			got, want := firstLine(in, max), refFirstLine(in, max)
			if got != want {
				t.Fatalf("firstLine(%q, %d) = %q, want %q", in, max, got, want)
			}
		}
	}
}

func TestClipBodyMatchesReference(t *testing.T) {
	inputs := []string{
		"",
		"  padded body  ",
		"short",
		strings.Repeat("x", 4095),
		strings.Repeat("x", 4096),
		strings.Repeat("x", 4097),
		// CJK/emoji multi-byte cases moved to TestClipBodyDoesNotSplitUTF8:
		// ticket 38 changed raw byte cuts to rune-boundary cuts, so they no longer
		// match the pre-C9 reference by design. The é case stays because byte 4096
		// is already a rune boundary there (2-byte runes).
		"  " + strings.Repeat("é", 3000) + "  ",
	}
	for _, in := range inputs {
		got, want := clipBody(in), refClipBody(in)
		if got != want {
			t.Fatalf("clipBody(%d-byte input) = %q, want %q", len(in), got, want)
		}
	}
}

func TestCompactFactMatchesReference(t *testing.T) {
	for _, in := range truncationInputs() {
		payload, err := json.Marshal(map[string]any{"summary": in})
		if err != nil {
			t.Fatal(err)
		}
		m := compactFact(&db.Node{ID: 1, Kind: db.KindFact, State: "open", Payload: payload})
		got, _ := m["summary"].(string)
		want, wantCut := refCompactFactSummary(in)
		if got != want {
			t.Fatalf("compactFact summary %q = %q, want %q", in, got, want)
		}
		if _, has := m["summary_truncated"]; has != wantCut {
			t.Fatalf("compactFact summary %q truncated flag = %v, want %v", in, has, wantCut)
		}
	}
}

func TestOverviewTextBudgetTakeMatchesReference(t *testing.T) {
	values := []any{nil, "", "alpha", "  中文测试内容  ", "🔴🟠🟡🔵", 12345}
	for _, remaining := range []int{-1, 0, 1, 2, 3, 5, 10} {
		for _, fieldLimit := range []int{0, 1, 2, 3, 5, 20} {
			for _, v := range values {
				gotBudget := overviewTextBudget{remaining: remaining}
				wantBudget := overviewTextBudget{remaining: remaining}
				got := gotBudget.take(v, fieldLimit)
				want := refTake(&wantBudget, v, fieldLimit)
				if got != want || gotBudget != wantBudget {
					t.Fatalf("take(%v, %d) remaining=%d = (%q, %+v), want (%q, %+v)",
						v, fieldLimit, remaining, got, gotBudget, want, wantBudget)
				}
			}
		}
	}
}

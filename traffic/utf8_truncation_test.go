package traffic

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func assertLongestValidPrefixUTF8(t *testing.T, s, head string, max int) {
	t.Helper()
	if !utf8.ValidString(head) {
		t.Fatalf("prefix is not valid UTF-8: %q", head)
	}
	if !strings.HasPrefix(s, head) {
		t.Fatalf("prefix %q is not a prefix of input %q", head, s)
	}
	if len(head) > max {
		t.Fatalf("prefix is %d bytes, over the %d-byte limit", len(head), max)
	}
	rest := s[len(head):]
	if rest == "" {
		t.Fatalf("expected a truncated prefix, got the whole input")
	}
	r, _ := utf8.DecodeRuneInString(rest)
	if len(head)+utf8.RuneLen(r) <= max {
		t.Fatalf("prefix %d bytes leaves room for the next %d-byte rune within %d", len(head), utf8.RuneLen(r), max)
	}
}

// TestClipDoesNotSplitUTF8 pins ticket 38: the traffic preview clip must cut on
// a rune boundary.
func TestClipDoesNotSplitUTF8(t *testing.T) {
	for _, tc := range []struct {
		in  string
		max int
	}{
		{"中文请求体内容", 4}, // s[4] is inside 文 (3..5)
		{"中文请求体内容", 1}, // inside 中
		{"🔴🟠🟡🔵", 5},    // inside 🟠 (4..7)
		{"a" + strings.Repeat("中", 3), 2},
	} {
		out := clip(tc.in, tc.max)
		suffix := fmt.Sprintf("\n... [truncated, %d bytes total; full content in the traffic file tree] ...", len(tc.in))
		if !strings.HasSuffix(out, suffix) {
			t.Fatalf("clip(%q, %d) lost its suffix: %q", tc.in, tc.max, out)
		}
		head := strings.TrimSuffix(out, suffix)
		if !utf8.ValidString(out) {
			t.Fatalf("clip(%q, %d) emitted invalid UTF-8: %q", tc.in, tc.max, out)
		}
		// For max=1 with a 3-byte first rune, the longest valid prefix is empty.
		if tc.max == 1 && strings.HasPrefix(tc.in, "中") {
			if head != "" {
				t.Fatalf("clip(%q, %d) head = %q, want empty (no rune fits)", tc.in, tc.max, head)
			}
			continue
		}
		assertLongestValidPrefixUTF8(t, tc.in, head, tc.max)
	}
}

// TestSanitizeDoesNotSplitUTF8 pins ticket 38: sanitize's 120-byte filename cap
// must cut on a rune boundary.
func TestSanitizeDoesNotSplitUTF8(t *testing.T) {
	const max = 120
	in := "a" + strings.Repeat("中", 41) // 124 bytes: cut 120 lands inside a rune
	out := sanitize(in)
	if !utf8.ValidString(out) {
		t.Fatalf("sanitize emitted invalid UTF-8: %q", out)
	}
	assertLongestValidPrefixUTF8(t, in, out, max)
}

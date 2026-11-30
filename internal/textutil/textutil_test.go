package textutil

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCutRunes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		n    int
		want string
		cut  bool
	}{
		{"empty zero", "", 0, "", false},
		{"empty one", "", 1, "", false},
		{"ascii zero", "abc", 0, "", true},
		{"ascii negative", "abc", -2, "", true},
		{"ascii one", "abc", 1, "a", true},
		{"ascii under", "abc", 2, "ab", true},
		{"ascii exact", "abc", 3, "abc", false},
		{"ascii over", "abc", 4, "abc", false},
		{"cjk", "中文测试", 2, "中文", true},
		{"cjk exact", "中文测试", 4, "中文测试", false},
		{"emoji", "🔴🟠🟡", 1, "🔴", true},
		{"emoji exact", "🔴🟠🟡", 3, "🔴🟠🟡", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, cut := CutRunes(tc.in, tc.n)
			if got != tc.want || cut != tc.cut {
				t.Fatalf("CutRunes(%q, %d) = (%q, %v), want (%q, %v)", tc.in, tc.n, got, cut, tc.want, tc.cut)
			}
		})
	}
}

func TestTruncateRunes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"empty", "", 3, ""},
		{"zero unlimited", "abcdef", 0, "abcdef"},
		{"negative unlimited", "abcdef", -1, "abcdef"},
		{"max one no ellipsis", "abcdef", 1, "a"},
		{"max two", "abcdef", 2, "a…"},
		{"exact", "abcdef", 6, "abcdef"},
		{"over", "abcdef", 7, "abcdef"},
		{"cjk budget", "中文测试", 3, "中文…"},
		{"emoji budget", "🔴🟠🟡🔵", 2, "🔴…"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TruncateRunes(tc.in, tc.max, "…")
			if got != tc.want {
				t.Fatalf("TruncateRunes(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
			}
			if tc.max > 0 && utf8.RuneCountInString(got) > tc.max {
				t.Fatalf("result %q exceeds the %d-rune budget", got, tc.max)
			}
		})
	}
}

func TestCutBytes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		n    int
		want string
		cut  bool
	}{
		{"empty zero", "", 0, "", false},
		{"empty one", "", 1, "", false},
		{"ascii zero", "abc", 0, "", true},
		{"ascii negative", "abc", -1, "", true},
		{"ascii one", "abc", 1, "a", true},
		{"ascii exact", "abc", 3, "abc", false},
		{"ascii over", "abc", 4, "abc", false},
		{"cjk split", "αβγ", 3, "αβγ"[:3], true},
		{"invalid bytes kept", "a\x80b", 2, "a\x80", true},
		{"invalid stray continuation not over-cut", "a\x80b", 1, "a", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, cut := CutBytes(tc.in, tc.n)
			if got != tc.want || cut != tc.cut {
				t.Fatalf("CutBytes(%q, %d) = (%q, %v), want (%q, %v)", tc.in, tc.n, got, cut, tc.want, tc.cut)
			}
		})
	}
}

func TestCutBytesRune(t *testing.T) {
	cases := []struct {
		name string
		in   string
		n    int
		want string
		cut  bool
	}{
		{"empty zero", "", 0, "", false},
		{"empty one", "", 1, "", false},
		{"ascii zero", "abc", 0, "", true},
		{"ascii negative", "abc", -1, "", true},
		{"ascii one", "abc", 1, "a", true},
		{"ascii exact", "abc", 3, "abc", false},
		{"ascii over", "abc", 4, "abc", false},
		{"cjk boundary", "αβγ", 4, "αβ", true},
		{"cjk split", "αβγ", 3, "α", true}, // β spans bytes 2..4, so 3 is inside it
		{"cjk inside rune", "中文字", 4, "中", true},
		{"emoji inside rune", "🔴🟠", 6, "🔴", true},
		{"invalid bytes kept", "a\x80b", 2, "a\x80", true},
		{"invalid stray continuation not over-cut", "a\x80b", 1, "a", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, cut := CutBytesRune(tc.in, tc.n)
			if got != tc.want || cut != tc.cut {
				t.Fatalf("CutBytesRune(%q, %d) = (%q, %v), want (%q, %v)", tc.in, tc.n, got, cut, tc.want, tc.cut)
			}
			if utf8.ValidString(tc.in) && !utf8.ValidString(got) {
				t.Fatalf("CutBytesRune(%q, %d) emitted invalid UTF-8: %q", tc.in, tc.n, got)
			}
		})
	}
}

func TestTruncateBytes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"empty", "", 3, ""},
		{"zero unlimited", "abcdef", 0, "abcdef"},
		{"negative unlimited", "abcdef", -1, "abcdef"},
		{"shorter than ellipsis", "abcdef", 1, "a"},
		{"exactly ellipsis", "abcdef", 3, "…"},
		{"ascii budget", "abcdef", 5, "ab…"},
		{"exact", "abcdef", 6, "abcdef"},
		{"over", "abcdef", 7, "abcdef"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TruncateBytes(tc.in, tc.max, "…")
			if got != tc.want {
				t.Fatalf("TruncateBytes(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
			}
		})
	}

	// Valid UTF-8 must stay valid and within the byte budget for every cut.
	inputs := []string{
		"éééééé",
		"mixed éé content content",
		"aébécédé",
		"🔴🟠🟡🔵",
		strings.Repeat("éé", 100),
	}
	for _, in := range inputs {
		for max := 1; max <= len(in)+2; max++ {
			got := TruncateBytes(in, max, "…")
			if !utf8.ValidString(got) {
				t.Fatalf("input %q max=%d: produced invalid UTF-8 %q", in, max, got)
			}
			if len(got) > max {
				t.Fatalf("input %q max=%d: result of %d bytes exceeds the limit", in, max, len(got))
			}
		}
	}

	// An already-invalid tail is preserved, not repaired: the rune-start backoff
	// only steps over continuation bytes.
	if got := TruncateBytes("a\x80b", 2, "…"); got != "a\x80" {
		t.Fatalf("invalid tail was not preserved: %q", got)
	}
}

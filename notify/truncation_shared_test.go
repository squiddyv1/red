package notify

import (
	"testing"
	"unicode/utf8"
)

// refTruncateBytes is the pre-C9 implementation, copied verbatim as a reference
// for the shared helper. Output must stay byte-identical.
func refTruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget := max - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		budget = max
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// refTruncateRunes is the pre-C9 implementation, copied verbatim.
func refTruncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + ellipsis
}

func TestNotifyTruncationMatchesReference(t *testing.T) {
	inputs := []string{
		"",
		"a",
		"abcdef",
		"mixed éé content content",
		"中文测试内容",
		"🔴🟠🟡🔵",
		"a\x80b", // already-invalid UTF-8 must behave the same
		"<b>Title</b><a href=\"https://example.com/very/long/path\">View</a>",
	}
	for _, in := range inputs {
		for max := -2; max <= len(in)+2; max++ {
			got, want := TruncateBytes(in, max), refTruncateBytes(in, max)
			if got != want {
				t.Fatalf("TruncateBytes(%q, %d) = %q, want %q", in, max, got, want)
			}
		}
		rc := utf8.RuneCountInString(in)
		for max := -2; max <= rc+2; max++ {
			got, want := TruncateRunes(in, max), refTruncateRunes(in, max)
			if got != want {
				t.Fatalf("TruncateRunes(%q, %d) = %q, want %q", in, max, got, want)
			}
		}
	}
}

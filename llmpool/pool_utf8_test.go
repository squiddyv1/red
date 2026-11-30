package llmpool

import (
	"errors"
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

// TestTrimErrDoesNotSplitUTF8 pins ticket 38: trimErr must cut on a rune
// boundary instead of raw byte 300.
func TestTrimErrDoesNotSplitUTF8(t *testing.T) {
	const max = 300
	for _, in := range []string{
		"a" + strings.Repeat("中", 200),           // cut 300 lands inside a 3-byte rune
		"mixed éé\n" + strings.Repeat("内容", 120), // same, after newline flattening
	} {
		norm := strings.TrimSpace(strings.ReplaceAll(in, "\n", " "))
		out := trimErr(errors.New(in))
		if !utf8.ValidString(out) {
			t.Fatalf("trimErr emitted invalid UTF-8 for a %d-byte error", len(in))
		}
		if !strings.HasSuffix(out, "…") {
			t.Fatalf("trimErr output lost its ellipsis: %q", out)
		}
		assertLongestValidPrefixUTF8(t, norm, strings.TrimSuffix(out, "…"), max)
	}
}

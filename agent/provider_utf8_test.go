package agent

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// assertLongestValidPrefixUTF8 checks that head is the longest prefix of s that
// is valid UTF-8 and fits in max bytes.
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

// TestClipBodyDoesNotSplitUTF8 pins ticket 38: clipBody must cut on a rune
// boundary instead of raw byte 4096.
func TestClipBodyDoesNotSplitUTF8(t *testing.T) {
	const limit = 4096
	for _, in := range []string{
		strings.Repeat("中", 2000), // 6000 bytes: cut 4096 lands inside a 3-byte rune
		"aa" + strings.Repeat("中", 2000),
	} {
		trimmed := strings.TrimSpace(in)
		out := clipBody(in)
		suffix := fmt.Sprintf("…(truncated, %d bytes total)", len(trimmed))
		if !strings.HasSuffix(out, suffix) {
			start := len(out) - 80
			if start < 0 {
				start = 0
			}
			t.Fatalf("clipBody output lost its suffix: %q", out[start:])
		}
		head := strings.TrimSuffix(out, suffix)
		if !utf8.ValidString(out) {
			t.Fatalf("clipBody emitted invalid UTF-8 for a %d-byte input", len(in))
		}
		assertLongestValidPrefixUTF8(t, trimmed, head, limit)
	}
}

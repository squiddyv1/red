// Package textutil holds the truncation primitives shared by notification
// rendering, traffic previews, agent output caps and pool error logs.
//
// Two budget conventions exist in the codebase and are deliberately kept apart:
// notify counts the ellipsis inside the limit (the result never exceeds it),
// while the agent helpers append a suffix after the budget (the result is the
// budget plus the suffix). Callers pick the primitive that matches their
// platform; the suffix and the budget arithmetic stay at the call site.
package textutil

import "unicode/utf8"

// CutRunes returns the first n runes of s and reports whether s was longer.
// n <= 0 yields the empty prefix for non-empty input.
func CutRunes(s string, n int) (string, bool) {
	if n <= 0 {
		return "", len(s) > 0
	}
	r := []rune(s)
	if len(r) <= n {
		return s, false
	}
	return string(r[:n]), true
}

// TruncateRunes cuts s to at most max runes, counting ellipsis inside max.
// max <= 0 means unlimited. When max == 1 the first rune is returned without
// the ellipsis so the result still fits.
func TruncateRunes(s string, max int, ellipsis string) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + ellipsis
}

// CutBytes returns the first n bytes of s and reports whether s was longer.
// It does not respect rune boundaries: byte-slicing stays byte-slicing.
func CutBytes(s string, n int) (string, bool) {
	if n <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= n {
		return s, false
	}
	return s[:n], true
}

// CutBytesRune is CutBytes backed off to a rune boundary, so the cut never
// splits a multi-byte UTF-8 character. It reports whether s was longer. Only a
// cut that actually lands inside a rune moves: a cut on a rune start, and a cut
// after an already-invalid byte, keep the raw CutBytes result.
func CutBytesRune(s string, n int) (string, bool) {
	if n <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= n {
		return s, false
	}
	start := n
	for start > 0 && !utf8.RuneStart(s[start]) {
		start--
	}
	if start < n {
		if r, size := utf8.DecodeRuneInString(s[start:]); (r != utf8.RuneError || size != 1) && start+size > n {
			return s[:start], true
		}
	}
	return s[:n], true
}

// TruncateBytes cuts s to at most max bytes on a rune boundary, counting the
// ellipsis inside max. max <= 0 means unlimited. When max is smaller than the
// ellipsis, the ellipsis is dropped so the result never exceeds max.
//
// The back-off steps only over continuation bytes, so an already-invalid UTF-8
// tail is preserved instead of repaired (see B7, a separate ticket).
func TruncateBytes(s string, max int, ellipsis string) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget := max - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		// max is shorter than the ellipsis itself: give up the ellipsis and
		// just truncate, so the result does not exceed max.
		budget = max
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

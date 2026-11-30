package llmpool

import (
	"errors"
	"strings"
	"testing"
)

// refTrimErr is the pre-C9 implementation, copied verbatim: it slices raw bytes,
// so its invalid-UTF-8 behavior is intentional (B7 is a separate ticket).
func refTrimErr(err error) string {
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func TestTrimErrMatchesReference(t *testing.T) {
	inputs := []error{
		errors.New(""),
		errors.New("short error"),
		errors.New("line one\nline two\n"),
		errors.New(strings.Repeat("x", 299)),
		errors.New(strings.Repeat("x", 300)),
		errors.New(strings.Repeat("x", 301)),
		errors.New(strings.Repeat("x", 400)),
		errors.New(strings.Repeat("中文错误", 100)),
		errors.New(strings.Repeat("🔴", 100)),
		errors.New("mixed éé\n" + strings.Repeat("内容", 120)),
		errors.New("a\x80" + strings.Repeat("b", 400)),
	}
	for _, in := range inputs {
		got, want := trimErr(in), refTrimErr(in)
		if got != want {
			t.Fatalf("trimErr(%q) = %q, want %q", in.Error(), got, want)
		}
	}
}

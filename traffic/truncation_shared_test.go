package traffic

import (
	"fmt"
	"testing"
)

// refClip is the pre-C9 implementation, copied verbatim: raw byte slicing with
// the traffic-specific suffix. The invalid-UTF-8 behavior is intentional (B7 is
// a separate ticket), so it must stay identical.
func refClip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n... [truncated, %d bytes total; full content in the traffic file tree] ...", len(s))
}

func TestClipMatchesReference(t *testing.T) {
	inputs := []string{
		"",
		"a",
		"short body",
		"中文请求体内容",
		"🔴🟠🟡🔵",
		"a\x80b",
	}
	for _, in := range inputs {
		for max := 0; max <= len(in)+2; max++ {
			got, want := clip(in, max), refClip(in, max)
			if got != want {
				t.Fatalf("clip(%q, %d) = %q, want %q", in, max, got, want)
			}
		}
	}
}

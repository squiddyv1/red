package traffic

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// refClip is the pre-C9 implementation, copied verbatim: raw byte slicing with
// the traffic-specific suffix. It is only used as a reference for ASCII and
// already-invalid inputs, where the rune-boundary fix (ticket 38) is a no-op.
func refClip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n... [truncated, %d bytes total; full content in the traffic file tree] ...", len(s))
}

func clipSuffix(total int) string {
	return fmt.Sprintf("\n... [truncated, %d bytes total; full content in the traffic file tree] ...", total)
}

func TestClipMatchesReference(t *testing.T) {
	inputs := []string{
		"",
		"a",
		"short body",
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

// TestClipMultiByteIsRuneSafe covers the multi-byte inputs that the pre-C9
// reference could split (ticket 38 changed that behavior on purpose), so they
// are pinned to the rune-safe expectation instead of the raw-byte reference.
func TestClipMultiByteIsRuneSafe(t *testing.T) {
	for _, in := range []string{"中文请求体内容", "🔴🟠🟡🔵"} {
		for max := 0; max <= len(in)+2; max++ {
			out := clip(in, max)
			if !utf8.ValidString(out) {
				t.Fatalf("clip(%q, %d) emitted invalid UTF-8: %q", in, max, out)
			}
			if max < len(in) {
				if !strings.HasSuffix(out, clipSuffix(len(in))) {
					t.Fatalf("clip(%q, %d) lost its suffix: %q", in, max, out)
				}
				head := strings.TrimSuffix(out, clipSuffix(len(in)))
				if len(head) > max || !strings.HasPrefix(in, head) {
					t.Fatalf("clip(%q, %d) head %q is not a prefix within the budget", in, max, head)
				}
				rest := in[len(head):]
				if rest != "" {
					r, _ := utf8.DecodeRuneInString(rest)
					if len(head)+utf8.RuneLen(r) <= max {
						t.Fatalf("clip(%q, %d) head %q leaves room for one more rune", in, max, head)
					}
				}
			}
		}
	}
}

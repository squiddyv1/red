package enrich

// Perf-survey benchmark for the non-AI part of an HTTP probe. The probe itself
// is network-bound; this isolates what the engine does with the body it gets.

import (
	"strings"
	"testing"
)

func benchHTML(n int) []byte {
	var sb strings.Builder
	sb.Grow(n)
	sb.WriteString("<html><head><title>Login &mdash; Acme Portal</title>")
	for sb.Len() < n {
		sb.WriteString(`<div class="row"><a href="/app/item?id=42">Item</a> <span>status ok</span></div>`)
	}
	sb.WriteString("</head><body></body></html>")
	return []byte(sb.String())
}

// BenchmarkExtractTitle measures the title scrape over a realistic page and a
// page with no title at all (the worst case: one full failed scan).
func BenchmarkExtractTitle(b *testing.B) {
	for _, size := range []int{20 << 10, 200 << 10, 1 << 20} {
		body := benchHTML(size)
		b.Run("with-title", func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if extractTitle(body) == "" {
					b.Fatal("no title")
				}
			}
		})
		noTitle := []byte(strings.Replace(string(body), "<title>", "<div>", 1))
		b.Run("no-title", func(b *testing.B) {
			b.SetBytes(int64(len(noTitle)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = extractTitle(noTitle)
			}
		})
	}
}

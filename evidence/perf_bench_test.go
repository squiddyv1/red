package evidence

// Perf-survey benchmark for the per-body cost of freezing finding evidence. It
// is not on the capture path: it runs when a finding binds traffic (and once
// more per download, which re-verifies the hash by reading the file twice).

import (
	"bytes"
	"testing"
)

func BenchmarkWriteBody(b *testing.B) {
	for _, size := range []int{2 << 10, 1 << 20} {
		body := bytes.Repeat([]byte("abcdefgh"), size/8)
		b.Run(map[int]string{2 << 10: "2k", 1 << 20: "1m"}[size], func(b *testing.B) {
			s := &Store{Dir: b.TempDir()}
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				// A fresh temp file each time, so this is the first-write path
				// (hash + fsync + rename + directory fsync), not the dedup hit.
				body[0] = byte(i)
				if _, err := s.writeBody(bytes.NewReader(body), int64(len(body)), ""); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

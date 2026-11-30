package traffic

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestExchangeIDCollisionKeepsEveryCapture reproduces the 10k/second id wrap:
// a capture whose "<unix>-NNNN" id is already taken must be written under the
// next sequence number, never silently replace the earlier row, body and FTS
// entry. Both capture paths share insertExchange, so both are covered.
func TestExchangeIDCollisionKeepsEveryCapture(t *testing.T) {
	cases := []struct {
		name   string
		marker string
		record func(*testing.T, *Traffic)
	}{
		{
			name:   "proxy",
			marker: "CAPTURE-PROXY-BODY",
			record: func(_ *testing.T, tr *Traffic) {
				tr.record(newFlow("collide.example.com", "GET", "/proxy", nil, []byte("CAPTURE-PROXY-BODY")))
			},
		},
		{
			name:   "external",
			marker: "CAPTURE-EXTERNAL-BODY",
			record: func(t *testing.T, tr *Traffic) {
				if err := tr.RecordExternal(ExternalExchange{
					Method:          "GET",
					URL:             "https://collide.example.com/external",
					ResponseHeaders: map[string]string{"content-type": "text/plain"},
					ResponseBody:    "CAPTURE-EXTERNAL-BODY",
				}); err != nil {
					t.Fatalf("RecordExternal: %v", err)
				}
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr, _ := openTraffic(t)

			// Seed the ids a capture in the next few seconds will map to. Covering
			// several seconds keeps the collision deterministic even if the clock
			// rolls over between setup and the capture.
			now := time.Now().Unix()
			seeds := map[string]string{}
			for i := int64(-1); i <= 2; i++ {
				unix := now + i
				id := fmt.Sprintf("%d-0000", unix)
				body := fmt.Sprintf("SEED-BODY-%d", unix)
				seedExchange(t, tr, id, unix, body)
				seeds[id] = body
			}

			// The next capture lands on suffix 0000 too, i.e. on a seeded id.
			tr.seq.Store(9999)
			c.record(t, tr)

			if n, err := tr.Count(); err != nil || n != len(seeds)+1 {
				t.Fatalf("Count = %d (err %v), want %d: a capture overwrote an earlier exchange", n, err, len(seeds)+1)
			}
			var bodies int
			if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchange_bodies`).Scan(&bodies); err != nil || bodies != len(seeds)+1 {
				t.Fatalf("exchange_bodies = %d (err %v), want %d: a capture overwrote an earlier body", bodies, err, len(seeds)+1)
			}

			for id, body := range seeds {
				req, resp, err := tr.Get(id)
				if err != nil {
					t.Fatalf("Get(%s): %v", id, err)
				}
				if !strings.Contains(req, body) || !strings.Contains(resp, body) {
					t.Fatalf("seeded exchange %s lost its body (req %q resp %q)", id, clip(req, 200), clip(resp, 200))
				}
				if !tr.fts {
					continue
				}
				if _, total, err := tr.Page(PageQuery{Body: body, RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 1 {
					t.Fatalf("FTS for seeded %s = %d (err %v), want 1", id, total, err)
				}
			}

			// The capture itself must have survived under a fresh id, with its body
			// and its FTS row intact.
			seedIDs := make([]any, 0, len(seeds))
			for id := range seeds {
				seedIDs = append(seedIDs, id)
			}
			ph := strings.TrimSuffix(strings.Repeat("?,", len(seedIDs)), ",")
			var captureID string
			if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE id NOT IN (`+ph+`)`, seedIDs...).Scan(&captureID); err != nil {
				t.Fatalf("capture row missing: %v", err)
			}
			_, resp, err := tr.Get(captureID)
			if err != nil {
				t.Fatalf("Get(capture %s): %v", captureID, err)
			}
			if !strings.Contains(resp, c.marker) {
				t.Fatalf("capture %s lost its body: %q", captureID, clip(resp, 200))
			}
			if tr.fts {
				if _, total, err := tr.Page(PageQuery{Body: c.marker, RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 1 {
					t.Fatalf("FTS for capture = %d (err %v), want 1", total, err)
				}
			}
		})
	}
}

func seedExchange(t *testing.T, tr *Traffic, id string, ts int64, body string) {
	t.Helper()
	b := tr.spill([]byte(body), "text/plain")
	if err := tr.insertExchange(id, ts, "seed.example.com", "GET", "/seed",
		"http://seed.example.com/seed", 200, "text/plain", 0, len(body),
		"GET /seed HTTP/1.1\n", b, "HTTP 200\n", b); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
}

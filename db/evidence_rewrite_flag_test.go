package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// Rewrite provenance is display metadata: it must not change a snapshot's
// content-addressed ID, so an older binary computes the same hash.
func TestTrafficSnapshotIDExcludesRewriteFlag(t *testing.T) {
	base := TrafficEvidenceSnapshot{
		SourceTrafficID: "tr-100",
		CapturedAt:      1700000000,
		URL:             "https://target.example/login",
		Method:          "POST",
		Status:          200,
		ContentType:     "application/json",
		ReqHead:         "POST /login HTTP/1.1\nHost: target.example\n",
		RespHead:        "HTTP 200\nContent-Type: application/json\n",
		ReqHash:         strings.Repeat("a", 64),
		RespHash:        strings.Repeat("b", 64),
		ReqLen:          42,
		RespLen:         128,
	}
	idPlain := TrafficSnapshotID(base)

	withFlag := base
	withFlag.Rewritten = true
	withFlag.RewriteRuleIDs = []int64{1, 2}
	if got := TrafficSnapshotID(withFlag); got != idPlain {
		t.Fatalf("TrafficSnapshotID changed with Rewritten=true/ids=[1,2]: got %s want %s", got, idPlain)
	}

	// Simulate an older binary whose struct lacked both fields.
	type legacyTrafficEvidenceSnapshot struct {
		ID              string    `json:"id"`
		SourceTrafficID string    `json:"source_traffic_id"`
		CapturedAt      int64     `json:"captured_at"`
		URL             string    `json:"url"`
		Method          string    `json:"method"`
		Status          int       `json:"status"`
		ContentType     string    `json:"content_type"`
		ReqHead         string    `json:"req_head,omitempty"`
		RespHead        string    `json:"resp_head,omitempty"`
		ReqHash         string    `json:"req_hash"`
		RespHash        string    `json:"resp_hash"`
		ReqLen          int64     `json:"req_len"`
		RespLen         int64     `json:"resp_len"`
		CreatedAt       time.Time `json:"created_at"`
	}
	norm := base.Normalize()
	legacy := legacyTrafficEvidenceSnapshot{
		SourceTrafficID: norm.SourceTrafficID,
		CapturedAt:      norm.CapturedAt,
		URL:             norm.URL,
		Method:          norm.Method,
		Status:          norm.Status,
		ContentType:     norm.ContentType,
		ReqHead:         norm.ReqHead,
		RespHead:        norm.RespHead,
		ReqHash:         norm.ReqHash,
		RespHash:        norm.RespHash,
		ReqLen:          norm.ReqLen,
		RespLen:         norm.RespLen,
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if want := hex.EncodeToString(sum[:]); idPlain != want {
		t.Fatalf("TrafficSnapshotID = %s, old-version hash = %s", idPlain, want)
	}
}

// Rewrite provenance survives the sealed-head insert/read round trip, and rule
// IDs are stored sorted and deduplicated.
func TestEvidenceRewriteProvenanceRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	tk, err := d.CreateTask("evidence rewrite provenance", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	snap := TrafficEvidenceSnapshot{
		SourceTrafficID: "tr-rewritten-1",
		CapturedAt:      1700000002,
		URL:             "https://rewritten.example/item",
		Method:          "POST",
		Status:          201,
		ContentType:     "application/json",
		ReqHead:         "POST /item HTTP/1.1\nAuthorization: Bearer topsecret\n",
		RespHead:        "HTTP 201\nSet-Cookie: sid=topsecret\n",
		ReqHash:         strings.Repeat("3", 64),
		RespHash:        strings.Repeat("4", 64),
		ReqLen:          10,
		RespLen:         20,
		Rewritten:       true,
		RewriteRuleIDs:  []int64{9, 2, 9, 5},
	}
	snap.ID = TrafficSnapshotID(snap)
	// The snapshot outlives the finding (it is reaped by the evidence GC), so
	// remove it here: a leftover sealed row would make another test's key-check
	// inspect it instead of its own. Runs after the deferred DeleteTask.
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM finding_traffic_bindings WHERE snapshot_id=$1`, snap.ID)
		_, _ = d.Exec(`DELETE FROM traffic_evidence_snapshots WHERE id=$1`, snap.ID)
	})

	var findingID int64
	if err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		rec, err := RecordFindingTx(context.Background(), tx, RecordFindingInput{
			TaskID: tk.ID, ExplorationID: tk.ExplorationID, Worker: "test",
			VulnClass: "TEST", Name: "rewritten finding", Severity: "medium", Summary: "provenance",
		}, []PreparedTrafficEvidence{{
			Ref:      TrafficRef{TrafficID: snap.SourceTrafficID, Role: "proof", Note: "rewritten"},
			Snapshot: snap,
		}})
		if err != nil {
			return err
		}
		findingID = rec.FindingID
		return nil
	}); err != nil {
		t.Fatalf("record rewritten snapshot: %v", err)
	}

	ft, err := d.GetFindingTraffic(context.Background(), findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ft.Bindings) != 1 {
		t.Fatalf("bindings = %d, want 1", len(ft.Bindings))
	}
	got := ft.Bindings[0].Snapshot
	if !got.Rewritten || !slices.Equal(got.RewriteRuleIDs, []int64{2, 5, 9}) {
		t.Fatalf("round-tripped snapshot = rewritten:%v ids:%v, want true [2 5 9]", got.Rewritten, got.RewriteRuleIDs)
	}
	if got.ID != snap.ID || TrafficSnapshotID(got) != got.ID {
		t.Fatalf("snapshot ID mismatch: got=%s want=%s recomputed=%s", got.ID, snap.ID, TrafficSnapshotID(got))
	}
	if got.ReqHead != snap.ReqHead || got.RespHead != snap.RespHead {
		t.Fatalf("heads mismatch after round-trip: req=%q resp=%q", got.ReqHead, got.RespHead)
	}
}

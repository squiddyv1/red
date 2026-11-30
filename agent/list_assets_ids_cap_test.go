package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// listAssetsIDsCap mirrors the ticket-41 cap: list_assets fetches at most this
// many ids through the ids branch and notes the truncation.
const listAssetsIDsCap = 100

// seedRootDomainAssets creates n root_domain assets with distinct last_seen
// values (so GetByIDs' ORDER BY is deterministic) and returns their ids in
// creation order. taskID stays 0, so GetByIDsInScope falls back to the global
// lookup and no task-scope setup is needed.
func seedRootDomainAssets(t *testing.T, d *db.DB, n int) []int64 {
	t.Helper()
	assets := d.Assets()
	ids := make([]int64, 0, n)
	stamp := time.Now().UnixNano()
	for i := 0; i < n; i++ {
		id, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{
			Domain: fmt.Sprintf("list-assets-cap-%d-%d.invalid", stamp, i),
		})
		if err != nil {
			t.Fatalf("seed asset %d: %v", i, err)
		}
		ids = append(ids, id)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs(ids) })
	for i, id := range ids {
		if _, err := d.Exec(`UPDATE assets SET last_seen = now() - ($1 * interval '1 second') WHERE id = $2`, i, id); err != nil {
			t.Fatalf("set last_seen for asset %d: %v", id, err)
		}
	}
	return ids
}

// callListAssetsRaw invokes list_assets with the given ids and returns the raw
// flattened result text.
func callListAssetsRaw(t *testing.T, d *db.DB, ids []int64) string {
	t.Helper()
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	raw, err := json.Marshal(map[string]any{"ids": ids})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.listAssets().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("list_assets Call error: %v", err)
	}
	return res.Flatten()
}

// TestListAssetsIDsCappedAt100 pins ticket 41: a request with more ids than the
// cap must return at most listAssetsIDsCap assets (the first ids in the given
// order) and carry a note telling the model how to fetch the rest.
func TestListAssetsIDsCappedAt100(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ids := seedRootDomainAssets(t, d, 150)

	text := callListAssetsRaw(t, d, ids)

	var got struct {
		Count  int               `json:"count"`
		Assets []json.RawMessage `json:"assets"`
		Note   string            `json:"note"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("decode result: %v; raw=%s", err, text)
	}

	if len(got.Assets) > listAssetsIDsCap {
		t.Fatalf("ids branch returned %d assets, want at most %d", len(got.Assets), listAssetsIDsCap)
	}
	if len(got.Assets) != listAssetsIDsCap {
		t.Fatalf("ids branch returned %d assets, want exactly %d (all 150 are in scope)", len(got.Assets), listAssetsIDsCap)
	}
	if got.Count != len(got.Assets) {
		t.Fatalf("count = %d, want %d (len(assets))", got.Count, len(got.Assets))
	}

	wantNote := fmt.Sprintf("showing %d of %d requested ids; request the rest in another call", listAssetsIDsCap, len(ids))
	if got.Note != wantNote {
		t.Fatalf("note = %q, want %q", got.Note, wantNote)
	}

	// The truncated slice is the first cap ids as given, not an arbitrary subset.
	allowed := make(map[int64]bool, listAssetsIDsCap)
	for _, id := range ids[:listAssetsIDsCap] {
		allowed[id] = true
	}
	for _, raw := range got.Assets {
		var a struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatalf("decode asset: %v", err)
		}
		if !allowed[a.ID] {
			t.Fatalf("returned asset id %d is outside the first %d requested ids", a.ID, listAssetsIDsCap)
		}
	}
}

// TestListAssetsIDsUnderCapUnchanged pins the other half of ticket 41: a request
// with at most the cap must return exactly the pre-change output — the same
// jsonResult({count, assets}) bytes, with no note field.
func TestListAssetsIDsUnderCapUnchanged(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ids := seedRootDomainAssets(t, d, 3)

	text := callListAssetsRaw(t, d, ids)

	// The pre-change handler serialized exactly this map. taskID is 0, so
	// GetByIDsInScope is a straight GetByIDs call.
	assets, err := d.Assets().GetByIDs(ids)
	if err != nil {
		t.Fatal(err)
	}
	want, err := jsonResult(map[string]any{"count": len(assets), "assets": assets})
	if err != nil {
		t.Fatal(err)
	}
	if text != want.Flatten() {
		t.Fatalf("under-cap result changed:\n got: %s\nwant: %s", text, want.Flatten())
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &top); err != nil {
		t.Fatal(err)
	}
	if _, ok := top["note"]; ok {
		t.Fatalf("under-cap result must not carry a note: %s", text)
	}
	if len(top) != 2 {
		t.Fatalf("under-cap result has unexpected fields: %s", text)
	}
}

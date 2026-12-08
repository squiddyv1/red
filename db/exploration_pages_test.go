package db

import (
	"testing"
)

// TestCollectKindPagesPastCap verifies multi-page accumulation past the old 1,000 cap
// preserves every record including the oldest item.
func TestCollectKindPagesPastCap(t *testing.T) {
	const total = 1001
	const pageSize = 1000
	records := make([]*Node, 0, total)
	for id := int64(total); id >= 1; id-- {
		records = append(records, &Node{ID: id, Kind: KindFinding})
	}
	var calls int
	all, err := CollectKindPages(func(before int64) ([]*Node, bool, error) {
		calls++
		var page []*Node
		for _, n := range records {
			if before <= 0 || n.ID < before {
				page = append(page, n)
				if len(page) == pageSize {
					hasMore := n.ID > 1
					return page, hasMore, nil
				}
			}
		}
		return page, false, nil
	})
	if err != nil {
		t.Fatalf("CollectKindPages: %v", err)
	}
	if calls != 2 {
		t.Fatalf("page calls = %d, want 2", calls)
	}
	if len(all) != total {
		t.Fatalf("collected %d records, want %d", len(all), total)
	}
	if all[len(all)-1].ID != 1 {
		t.Fatalf("oldest node id = %d, want 1", all[len(all)-1].ID)
	}
}

// TestListAllByKind verifies ListAllByKind fetches every finding across pages in PG.
func TestListAllByKind(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "list all by kind")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	const total = 15
	for i := range total {
		if _, err := es.AddNode(KindFinding, map[string]any{"name": i}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	all, err := es.ListAllByKind(KindFinding, 4)
	if err != nil {
		t.Fatalf("ListAllByKind: %v", err)
	}
	if len(all) != total {
		t.Fatalf("ListAllByKind = %d, want %d", len(all), total)
	}
}

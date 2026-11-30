package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
)

// TestManagerCloseDrainsEnrichAndClosesPG pins Manager.Close's shutdown path:
// enrichment is stopped before the PG pool closes, a nil engine is tolerated, and
// a second Close is harmless. The drain ordering itself is covered by
// enrich.TestCloseWaitsForInFlightJob (package server cannot inject engine work).
func TestManagerCloseDrainsEnrichAndClosesPG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}

	for _, tc := range []struct {
		name string
		eng  *enrich.Engine
	}{
		{"nil engine", nil},
		{"live engine", enrich.New(nil, nil, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pg, err := db.Open(dsn)
			if err != nil {
				t.Skipf("postgres unavailable (%v) — skipping", err)
			}
			m := &Manager{pg: pg, enrich: tc.eng}
			if err := m.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			if err := pg.Ping(); err == nil {
				t.Fatal("pg pool still open after Manager.Close")
			}
			// Idempotent: the engine and the pool both tolerate a second Close.
			if err := m.Close(); err != nil {
				t.Fatalf("second close: %v", err)
			}
		})
	}
}

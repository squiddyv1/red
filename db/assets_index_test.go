package db

import "testing"

// idx_av2_type_seen is a prefix of idx_av2_type_seen_id. A database upgraded
// from a version that built it must lose it when the schema is applied.
func TestAssetsTypeSeenPrefixIndexDropped(t *testing.T) {
	d := openTargetDB(t)
	if _, err := d.Exec(`CREATE INDEX IF NOT EXISTS idx_av2_type_seen ON assets(type, last_seen DESC)`); err != nil {
		t.Fatal(err)
	}
	d2 := openTargetDB(t) // Open applies the schema again
	has := func(name string) bool {
		var n int
		if err := d2.QueryRow(`SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname=$1`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	if has("idx_av2_type_seen") {
		t.Fatal("idx_av2_type_seen survives; idx_av2_type_seen_id already covers it")
	}
	if !has("idx_av2_type_seen_id") {
		t.Fatal("idx_av2_type_seen_id missing")
	}
}

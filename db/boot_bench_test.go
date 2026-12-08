package db

// Boot-path benchmarks: what db.Open does before the HTTP listener opens.
// Open runs the whole embedded schema.sql (idempotent DDL) plus seedBuiltins
// under the schema advisory lock; both are paid on every process start.
//
// Requires ARTEX_PG_DSN (skips otherwise). Run with -cpu 1:
//   go test ./db -run '^$' -bench 'BenchmarkBoot' -cpu 1 -benchmem -count 5
//   go test ./db -run 'TestBootPhases' -v

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"
)

func bootDSN(tb testing.TB) string {
	tb.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		tb.Skip("requires ARTEX_PG_DSN")
	}
	return dsn
}

// BenchmarkBootOpenExisting is the whole db.Open cost on an already-initialised
// database: connect, schema.sql, seedBuiltins.
func BenchmarkBootOpenExisting(b *testing.B) {
	dsn := bootDSN(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d, err := Open(dsn)
		if err != nil {
			b.Fatal(err)
		}
		if err := d.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkBootEnsureDatabase isolates the pre-open check that connects to the
// maintenance database and looks the target DB up (CREATE when missing), which
// every process start pays before the pooled connection is even opened.
func BenchmarkBootEnsureDatabase(b *testing.B) {
	dsn := bootDSN(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := ensureDatabase(dsn); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkBootSchemaOnly isolates the embedded schema exec (the idempotent DDL
// that runs on every start) from the seed queries.
func BenchmarkBootSchemaOnly(b *testing.B) {
	dsn := bootDSN(b)
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		b.Fatal(err)
	}
	defer sqlDB.Close()
	if err := sqlDB.Ping(); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
			return applySchemaWithRetry(context.Background(), conn, time.Sleep)
		}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkBootSeedBuiltins is the idempotent seed pass that follows the schema.
func BenchmarkBootSeedBuiltins(b *testing.B) {
	dsn := bootDSN(b)
	d, err := Open(dsn)
	if err != nil {
		b.Fatal(err)
	}
	defer d.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := d.seedBuiltins(); err != nil {
			b.Fatal(err)
		}
	}
}

// TestBootPhases prints a median-ish breakdown of db.Open on this database so
// the report can attribute the cold-start milliseconds to a phase.
func TestBootPhases(t *testing.T) {
	dsn := bootDSN(t)
	for i := 0; i < 5; i++ {
		start := time.Now()
		d, err := Open(dsn)
		if err != nil {
			t.Fatal(err)
		}
		open := time.Since(start)
		seedStart := time.Now()
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		seed := time.Since(seedStart)
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		t.Logf("run %d: db.Open=%s (open+connect), seedBuiltins=%s", i+1, open, seed)
	}
}

package server

// Boot-path benchmarks for the server package: the eager work between process
// start and the HTTP listener becoming ready. NewManager opens PostgreSQL,
// applies secrets/tables/settings and starts the traffic store; New seeds
// prompts/tools/agents, starts the scheduler and notifier, and loads LLM config.
//
// Requires ARTEX_PG_DSN (skips otherwise). Run with -cpu 1:
//   go test ./server -run '^$' -bench 'BenchmarkBoot' -cpu 1 -benchmem -count 5
//   go test ./server -run 'TestBootPhases' -v

import (
	"context"
	"os"
	"path/filepath"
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

// bootSkillDir points at the checkout's skills/ so warnBrokenSkills and the
// skill visibility seed do the same work production boot does.
func bootSkillDir(tb testing.TB) string {
	tb.Helper()
	wd, err := os.Getwd()
	if err != nil {
		tb.Fatal(err)
	}
	return filepath.Join(filepath.Dir(wd), "skills")
}

// BenchmarkBootNewManager measures everything NewManager does before the
// listener: pg open (schema+seeds), secret init, LLM record/usage table
// ensures, asset/enrich/interceptor construction, persisted settings.
func BenchmarkBootNewManager(b *testing.B) {
	bootDSN(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dir := b.TempDir()
		m, err := NewManager(dir, "")
		if err != nil {
			b.Fatal(err)
		}
		if err := m.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkBootServerNew measures the eager server.New work on top of an
// already-open manager: seeds, prompt/tool wiring, scheduler/notifier starts,
// LLM config load. The manager is built once outside the timer.
func BenchmarkBootServerNew(b *testing.B) {
	bootDSN(b)
	baseDir := b.TempDir()
	m, err := NewManager(baseDir, "")
	if err != nil {
		b.Fatal(err)
	}
	defer m.Close()
	skillDir := bootSkillDir(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		dataDir := b.TempDir()
		_ = New(ctx, m, skillDir, dataDir, dataDir)
		cancel()
	}
}

// TestBootPhases prints the phase split behind process start → ready.
func TestBootPhases(t *testing.T) {
	bootDSN(t)
	skillDir := bootSkillDir(t)
	for i := 0; i < 5; i++ {
		baseDir := t.TempDir()
		start := time.Now()
		m, err := NewManager(baseDir, "")
		if err != nil {
			t.Fatal(err)
		}
		manager := time.Since(start)
		ctx, cancel := context.WithCancel(context.Background())
		dataDir := t.TempDir()
		newStart := time.Now()
		_ = New(ctx, m, skillDir, dataDir, dataDir)
		srvNew := time.Since(newStart)
		cancel()
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		t.Logf("run %d: NewManager=%s server.New=%s", i+1, manager, srvNew)
	}
}

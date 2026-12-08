package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/tool"
)

func TestTaskLifecycleSnapshotCopiesContextSlices(t *testing.T) {
	task := &Task{
		Status:        "running",
		SourceTaskIDs: []int64{11, 12},
		CompanyIDs:    []int64{21, 22},
	}

	snapshot := task.lifecycleSnapshot()
	snapshot.SourceTaskIDs[0] = 99
	snapshot.CompanyIDs[0] = 98

	fresh := task.lifecycleSnapshot()
	if got := fresh.SourceTaskIDs[0]; got != 11 {
		t.Fatalf("snapshot source IDs alias task storage: got %d", got)
	}
	if got := fresh.CompanyIDs[0]; got != 21 {
		t.Fatalf("snapshot company IDs alias task storage: got %d", got)
	}

	sources := []int64{31, 32}
	companies := []int64{41, 42}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.SourceTaskIDs = sources
		state.CompanyIDs = companies
	})
	sources[0] = 97
	companies[0] = 96

	fresh = task.lifecycleSnapshot()
	if got := fresh.SourceTaskIDs[0]; got != 31 {
		t.Fatalf("lifecycle update retained caller source slice: got %d", got)
	}
	if got := fresh.CompanyIDs[0]; got != 41 {
		t.Fatalf("lifecycle update retained caller company slice: got %d", got)
	}
}

func TestTaskLifecycleSnapshotConcurrentConsistency(t *testing.T) {
	task := &Task{}
	writeState := func(generation int64, queued bool) {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = map[bool]string{true: "queued", false: "paused"}[queued]
			state.Queued = queued
			state.Paused = !queued
			state.QueuedAt = generation
			state.QueueMode = map[bool]string{true: "resume", false: "bootstrap"}[queued]
			state.CompletedAt = generation
			state.FirstRunAt = generation
			state.DeadlineAt = generation
			state.SourceTaskIDs = []int64{generation, generation + 1}
			state.CompanyIDs = []int64{generation, generation + 1}
		})
	}
	writeState(1, true)

	var wg sync.WaitGroup
	for writer := 0; writer < 4; writer++ {
		writer := writer
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 1; i <= 1000; i++ {
				generation := int64(writer*1000 + i)
				writeState(generation, generation%2 == 0)
			}
		}()
	}

	errCh := make(chan error, 4)
	for reader := 0; reader < 4; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				state := task.lifecycleSnapshot()
				if state.Queued == state.Paused {
					errCh <- fmt.Errorf("queued=%v paused=%v", state.Queued, state.Paused)
					return
				}
				wantStatus := map[bool]string{true: "queued", false: "paused"}[state.Queued]
				wantMode := map[bool]string{true: "resume", false: "bootstrap"}[state.Queued]
				if state.Status != wantStatus || state.QueueMode != wantMode {
					errCh <- fmt.Errorf("inconsistent status/mode: %+v", state)
					return
				}
				generation := state.QueuedAt
				if state.CompletedAt != generation || state.FirstRunAt != generation || state.DeadlineAt != generation ||
					len(state.SourceTaskIDs) != 2 || len(state.CompanyIDs) != 2 ||
					state.SourceTaskIDs[0] != generation || state.CompanyIDs[0] != generation {
					errCh <- fmt.Errorf("mixed lifecycle snapshot: %+v", state)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

const normaRipgrepChildEnv = "ARTEX_TEST_NORMA_RIPGREP_CHILD"

// newManagerAnyDB starts a manager on dir and closes it. The private data
// directories and the ripgrep setting are settled before the database is
// opened, so the outcome does not depend on PostgreSQL.
func newManagerAnyDB(dir string) {
	if m, err := NewManager(dir, ""); err == nil {
		m.Close()
	}
}

func normaStrPtr(s string) *string { return &s }

// Norma's Grep never installs ripgrep once a manager exists, whatever
// NORMA_RIPGREP_NO_INSTALL held before: unset, empty or blank. Norma resolves
// ripgrep once per process, so each case runs in a fresh test process whose
// PATH holds only a fake npm that records its arguments: no rg, no real npm,
// and the test runs without a network.
func TestNewManagerStopsNormaRipgrepInstall(t *testing.T) {
	if os.Getenv(normaRipgrepChildEnv) == "1" {
		normaRipgrepChild(t)
		return
	}
	for name, value := range map[string]*string{"unset": nil, "empty": new(string), "blank": normaStrPtr("  ")} {
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			record := filepath.Join(t.TempDir(), "npm-calls")
			npm := "#!/bin/sh\necho \"$*\" >> " + record + "\nexit 1\n"
			if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(npm), 0o755); err != nil {
				t.Fatal(err)
			}
			var env []string
			for _, kv := range os.Environ() {
				k, _, _ := strings.Cut(kv, "=")
				switch k {
				case "PATH", "NORMA_RIPGREP_NO_INSTALL", "NORMA_DISABLE_RIPGREP", "ARTEX_PG_DSN":
					continue
				}
				env = append(env, kv)
			}
			// An unreachable database: the child's TestMain and NewManager give up
			// on it at once instead of waiting for this suite's advisory lock.
			env = append(env, "PATH="+bin, normaRipgrepChildEnv+"=1",
				"ARTEX_PG_DSN=postgres://artex@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
			if value != nil {
				env = append(env, "NORMA_RIPGREP_NO_INSTALL="+*value)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestNewManagerStopsNormaRipgrepInstall$", "-test.count=1")
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), `RG env="1" path=""`) {
				t.Errorf("child did not end with the install disabled and no ripgrep:\n%s", out)
			}
			if calls, err := os.ReadFile(record); err == nil {
				t.Errorf("npm was run: %q", calls)
			}
		})
	}
}

// normaRipgrepChild builds a manager, then resolves ripgrep the way Norma's Grep
// does on its first call.
func normaRipgrepChild(t *testing.T) {
	newManagerAnyDB(t.TempDir())
	fmt.Printf("RG env=%q path=%q\n", os.Getenv("NORMA_RIPGREP_NO_INSTALL"), tool.RipgrepPath())
}

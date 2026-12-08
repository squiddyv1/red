package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// blockingTranscriptProvider holds its first completion open until the test
// releases it or the run's context is cancelled. It lets the test pin an agent
// run in flight across a shutdown, then observe what the run does afterwards.
type blockingTranscriptProvider struct {
	entered   chan struct{}
	cancelled chan struct{}
	release   <-chan struct{}
	once      sync.Once
	onceDone  sync.Once
}

func (p *blockingTranscriptProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.once.Do(func() { close(p.entered) })
	select {
	case <-ctx.Done():
		p.onceDone.Do(func() { close(p.cancelled) })
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	case <-p.release:
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "late worker answer after shutdown"}}}, "end_turn", llm.Usage{}, nil
	}
}

func (p *blockingTranscriptProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) { y(llm.StreamEvent{}, context.Canceled) }
}

// snapshotDataDir hashes every regular file under root, so a write that keeps a
// file's size (a rewrite in place) is still detected.
func snapshotDataDir(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out[rel] = fmt.Sprintf("%x:%d", sha256.Sum256(b), len(b))
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return out
}

// diffDataDir returns the paths that differ between two snapshots.
func diffDataDir(before, after map[string]string) []string {
	var changed []string
	for path, sum := range after {
		if before[path] != sum {
			changed = append(changed, path)
		}
	}
	for path := range before {
		if _, ok := after[path]; !ok {
			changed = append(changed, path+" (removed)")
		}
	}
	return changed
}

// TestManagerCloseDrainsTranscriptWriters pins a worker run inside the LLM call,
// closes the manager (the shutdown every server test's cleanup uses), and then
// asserts the data directory is frozen: after Close returns no goroutine may
// create or write the agent transcripts. A run that only stops because its LLM
// call happens to return later is a failure — shutdown must cancel and drain it.
func TestManagerCloseDrainsTranscriptWriters(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	dataDir := t.TempDir()
	s := New(context.Background(), m, dataDir, dataDir, dataDir)

	task, err := m.CreateTask("shutdown drain", "stay pinned in one blocked LLM call", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	// The manager closes inside this test, so the row is removed through a fresh
	// manager afterwards; a leaked non-terminal task would be restored (and run)
	// by the next server another test creates.
	t.Cleanup(func() {
		cm, err := NewManager(t.TempDir(), "")
		if err != nil {
			return
		}
		_, _ = cm.pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_ = cm.Close()
	})
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "block inside the worker LLM call"}, 1, nil, "seed")
	if err != nil {
		t.Fatal(err)
	}

	release := make(chan struct{})
	provider := &blockingTranscriptProvider{entered: make(chan struct{}), cancelled: make(chan struct{}), release: release}
	worker := agent.NewWorker(provider, "fixture-worker", dataDir,
		transcript.NewStore(filepath.Join(m.dir, "transcripts")), 100000, 4)
	worker.SetNonStreaming(func() bool { return true })
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, worker })

	s.engine.Run(s.ctx, task)

	// Wait until the run is genuinely in flight: the provider's first call has
	// started and the transcript file has been created.
	select {
	case <-provider.entered:
	case <-time.After(15 * time.Second):
		t.Fatal("worker run never reached the LLM call")
	}
	transcriptPath := filepath.Join(m.dir, "transcripts", fmt.Sprintf("exp%d-worker-i%d.jsonl", task.ExpID, intentID))
	deadline := time.Now().Add(15 * time.Second)
	for {
		if fi, err := os.Stat(transcriptPath); err == nil && fi.Size() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker transcript %s was not created before shutdown", transcriptPath)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Shutdown must stop and drain the pinned run before it returns.
	m.Close()
	frozen := snapshotDataDir(t, m.dir)

	// On a correct shutdown the run already ended on cancellation; nothing is
	// listening on release, and one check of the frozen directory is enough. If
	// the run survived Close, release it and watch the directory change.
	close(release)
	select {
	case <-provider.cancelled:
		if changed := diffDataDir(frozen, snapshotDataDir(t, m.dir)); len(changed) > 0 {
			t.Fatalf("data dir written after shutdown returned: %v", changed)
		}
		return
	default:
	}

	deadline = time.Now().Add(3 * time.Second)
	for {
		changed := diffDataDir(frozen, snapshotDataDir(t, m.dir))
		if len(changed) > 0 {
			t.Fatalf("data dir written after shutdown returned: %v", changed)
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

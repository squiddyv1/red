package agent

import (
	"context"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// Norma's background-task tools run commands in the panel process, outside
// the sandbox. While the sandbox is required, no production session may offer
// them to the model.
var backgroundTaskTools = []string{"Monitor", "TaskOutput", "TaskStop", "TaskList"}

// toolNamesProvider records the tool names of every request and answers each
// turn with plain end-of-turn text.
type toolNamesProvider struct {
	mu    sync.Mutex
	reqs  []llm.CompletionRequest
	calls int
}

func (p *toolNamesProvider) record(req llm.CompletionRequest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, req)
	p.calls++
}

func (p *toolNamesProvider) offered() map[string]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]bool{}
	for _, req := range p.reqs {
		for _, t := range req.Tools {
			out[t.Name] = true
		}
	}
	return out
}

func (p *toolNamesProvider) called() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls > 0
}

func (p *toolNamesProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.record(req)
		yield(llm.StreamEvent{Type: llm.SEMessageStop, StopReason: "end_turn"}, nil)
	}
}

func (p *toolNamesProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.record(req)
	return llm.Message{Role: llm.RoleAssistant}, "end_turn", llm.Usage{}, nil
}

// requireSandboxForTest puts the process in ARTEX_SANDBOX=required mode, with
// no tool augmentation or catalogue, for the duration of the test.
func requireSandboxForTest(t *testing.T) {
	t.Helper()
	t.Setenv("ARTEX_SANDBOX", sandbox.ModeRequired)
	oldEx, oldAug, oldRes := CurrentSandboxExecutor(), ToolAugment, ToolResolve
	t.Cleanup(func() {
		SetSandboxExecutor(oldEx)
		ToolAugment, ToolResolve = oldAug, oldRes
	})
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	ToolAugment, ToolResolve = nil, nil
	if !SandboxRequired() {
		t.Fatal("sandbox is not in required mode")
	}
}

// requireSandboxOffForTest puts the process in ARTEX_SANDBOX=off mode, with no
// tool augmentation or catalogue, for the duration of the test.
func requireSandboxOffForTest(t *testing.T) {
	t.Helper()
	t.Setenv("ARTEX_SANDBOX", sandbox.ModeOff)
	oldEx, oldAug, oldRes := CurrentSandboxExecutor(), ToolAugment, ToolResolve
	t.Cleanup(func() {
		SetSandboxExecutor(oldEx)
		ToolAugment, ToolResolve = oldAug, oldRes
	})
	SetSandboxExecutor(nil)
	ToolAugment, ToolResolve = nil, nil
	if SandboxRequired() {
		t.Fatal("sandbox is still required")
	}
}

func assertNoBackgroundTaskTools(t *testing.T, p *toolNamesProvider) {
	t.Helper()
	if !p.called() {
		t.Fatal("the session never sent a model request")
	}
	got := p.offered()
	for _, name := range backgroundTaskTools {
		if got[name] {
			t.Errorf("model was offered %s (offered: %v)", name, got)
		}
	}
}

func TestProductionSessionsOfferNoBackgroundTaskTools(t *testing.T) {
	requireSandboxForTest(t)
	workDir := t.TempDir()

	t.Run("chat execution agent", func(t *testing.T) {
		prov := &toolNamesProvider{}
		c := NewChatAgent(prov, "test-model", workDir, nil, 100000)
		if _, err := c.Chat(t.Context(), "assistant", "conv-bgtools", "hello", 1, 0, false, nil); err != nil {
			t.Fatal(err)
		}
		assertNoBackgroundTaskTools(t, prov)
	})

	// captureRun is the constructor the planner uses. Check it on its own too,
	// with a nil tool list: Norma reads nil as "install my own unconfined file
	// and shell tools", so the model must be offered no tools at all.
	t.Run("captureRun", func(t *testing.T) {
		prov := &toolNamesProvider{}
		if _, _, err := captureRun(t.Context(), agentcore.Options{Provider: prov, MaxTurns: 1}, "hello", nil); err != nil {
			t.Fatal(err)
		}
		if got := prov.offered(); len(got) != 0 {
			t.Fatalf("nil tool list offered %v, want no tools", got)
		}
	})
}

// Without the sandbox, a session that has no shell tool must still not gain a
// shell through Norma's background-task tools.
func TestSessionsWithoutShellOfferNoBackgroundTaskTools(t *testing.T) {
	requireSandboxOffForTest(t)
	prov := &toolNamesProvider{}
	if _, _, err := captureRun(t.Context(), agentcore.Options{Provider: prov, MaxTurns: 1}, "hello", nil); err != nil {
		t.Fatal(err)
	}
	assertNoBackgroundTaskTools(t, prov)
}

func TestHasShellTool(t *testing.T) {
	if hasShellTool(nil) {
		t.Fatal("nil tool list reported a shell tool")
	}
	tool := func(name string) actool.CoreTool { return actool.Build(actool.Spec{Name: name}) }
	if hasShellTool([]actool.CoreTool{tool("Read"), tool("Grep")}) {
		t.Fatal("a session without a shell tool reported one")
	}
	if !hasShellTool([]actool.CoreTool{tool("Read"), tool("Bash")}) {
		t.Fatal("a session with Bash was not detected")
	}
	if !hasShellTool(append([]actool.CoreTool{tool("Read")}, actool.ShellSessionTools()...)) {
		t.Fatal("a session with the interactive shell was not detected")
	}
}

// TestNoDirectNormaSessions keeps every session behind newSession: a direct
// agentcore.NewSession call would bring the background-task tools back.
func TestNoDirectNormaSessions(t *testing.T) {
	for _, root := range []string{".", "../server", "../cmd"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			if filepath.Base(path) == "session.go" && filepath.Clean(filepath.Dir(path)) == "." {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(src), "agentcore.NewSession(") {
				t.Errorf("%s calls agentcore.NewSession directly; use newSession", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

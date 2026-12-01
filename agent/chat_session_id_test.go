package agent

import (
	"context"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// sessionIDCountingProvider never answers: Chat must reject an unsafe session id
// before the provider is called.
type sessionIDCountingProvider struct{ calls int }

func (p *sessionIDCountingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *sessionIDCountingProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{}, nil
}

func TestValidChatSessionID(t *testing.T) {
	ok := []string{
		"conv-1",
		"conv-stable",
		"conv-hook-reach",
		"conv-987654",
		"conv-dial-probe",
		"conv-new",
		"conv-broken",
		"conv-" + strings.Repeat("9", 19),
	}
	for _, id := range ok {
		if !validChatSessionID(id) {
			t.Fatalf("%q rejected", id)
		}
	}
	bad := []string{
		"",
		".",
		"..",
		"../etc",
		"conv/../etc",
		`conv\windows`,
		"/etc/passwd",
		"conv-1/foo",
		"a.b",
		"conv 1",
		"conv:1",
		strings.Repeat("a", maxChatSessionID+1),
	}
	for _, id := range bad {
		if validChatSessionID(id) {
			t.Fatalf("%q accepted", id)
		}
	}
}

func TestChatRejectsUnsafeSessionID(t *testing.T) {
	p := &sessionIDCountingProvider{}
	workDir := t.TempDir()
	c := NewChatAgent(p, "test-model", workDir, nil, 100000)
	for _, id := range []string{"..", "../etc", "conv/../etc", `..\windows`, "/etc/passwd", "conv-1/foo"} {
		if _, err := c.Chat(t.Context(), "assistant", id, "hello", 1, 0, false, nil); err == nil {
			t.Fatalf("%q accepted", id)
		}
		if p.calls != 0 {
			t.Fatalf("provider called for %q: %d calls", id, p.calls)
		}
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("unsafe session id created %v under workDir", entries)
	}
	if _, err := os.Stat(filepath.Join(workDir, "etc")); !os.IsNotExist(err) {
		t.Fatalf("escaped path created: %v", err)
	}
}

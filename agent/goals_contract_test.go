package agent

import (
	"context"
	"iter"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type boundaryProvider struct {
	mu    sync.Mutex
	reqs  []llm.CompletionRequest
	calls int
}

func (p *boundaryProvider) record(req llm.CompletionRequest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, req)
	p.calls++
}

func (p *boundaryProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.record(req)
		yield(llm.StreamEvent{Type: llm.SEMessageStop, StopReason: "end_turn"}, nil)
	}
}

func (p *boundaryProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.record(req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("no goals")}}, "end_turn", llm.Usage{}, nil
}

// The goal decomposer's system prompt is one static segment: every request must
// carry a cache breakpoint, or each turn resends the prompt and tools uncached.
func TestGoalDecomposerRequestsCarryACacheBoundary(t *testing.T) {
	prov := &boundaryProvider{}
	_ = DecomposeGoals(t.Context(), prov, t.TempDir(), "Audit auth on lab.local", "", nil, nil, 0, nil)
	prov.mu.Lock()
	defer prov.mu.Unlock()
	if len(prov.reqs) == 0 {
		t.Fatal("the decomposer never called the model")
	}
	for i, req := range prov.reqs {
		if req.DynamicBoundary < 1 {
			t.Fatalf("request %d: DynamicBoundary=%d, want the system prompt cached", i, req.DynamicBoundary)
		}
	}
}

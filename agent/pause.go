package agent

import (
	"context"
	"sync"
)

// PauseRequest is the per-run flag a tool uses to ask the engine to pause its
// intent at the next turn boundary. Cancelling the run from inside the tool (the
// old ask_operator path) discarded that tool's own result as "tool execution
// interrupted"; a request keeps a normal result and lets runIntent settle
// running→paused with a reason after Execute returns.
type PauseRequest struct {
	mu     sync.Mutex
	asked  bool
	reason string
}

// Request records a pause request and why. The first request wins, so a later
// tool call cannot overwrite the reason the operator will resume from.
func (p *PauseRequest) Request(reason string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.asked {
		return
	}
	p.asked = true
	p.reason = reason
}

// Requested reports whether a tool asked for the pause.
func (p *PauseRequest) Requested() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

// Reason returns the recorded pause reason (empty when none was given).
func (p *PauseRequest) Reason() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reason
}

type pauseRequestKey struct{}

// WithPauseRequest attaches the per-run pause request to ctx. The engine creates
// it before Execute and reads it back after; tools set it through the ctx.
func WithPauseRequest(ctx context.Context, p *PauseRequest) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, pauseRequestKey{}, p)
}

// PauseRequestFrom returns the per-run pause request, or nil when the run was
// wired without one (e.g. a tool driven directly by a test).
func PauseRequestFrom(ctx context.Context) *PauseRequest {
	p, _ := ctx.Value(pauseRequestKey{}).(*PauseRequest)
	return p
}

// PauseTurnRefusal is the PreToolUse message once a tool has requested a pause:
// the remaining tools of the turn are refused so the turn ends and the engine
// can commit the paused state.
const PauseTurnRefusal = "[Waiting for the operator] ask_operator delivered its question and this intent is now pausing: " +
	"do not call any more tools. End this turn; the operator's reply will resume this run as your next input."

// PauseAwaitingOperatorSummary is the run-result text for a run that paused on a
// tool's request. It must not claim the user paused the Worker: nobody clicked
// anything; the run stopped at a turn boundary so the tool result survived.
func PauseAwaitingOperatorSummary() string {
	return "(run paused: " + AbortWorkAwaitingOperator.Short +
		"; the ask_operator question was delivered and recorded in this intent's chat — reply there to resume this run with your answer, unfinished)"
}

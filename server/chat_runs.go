package server

import (
	"context"
	"sync"

	"github.com/Autumn-27/artex/agent"
)

// chatRuns holds the in-flight chat-turn bookkeeping for one chat surface: a
// busy marker per key plus the cancel func for that run. Task chat and the
// conversation page each own an instance so their key spaces and locks stay
// independent (task ids vs "conv-<id>").
type chatRuns struct {
	mu      sync.Mutex
	busy    map[string]bool
	cancels map[string]context.CancelCauseFunc
}

func newChatRuns() *chatRuns {
	return &chatRuns{
		busy:    map[string]bool{},
		cancels: map[string]context.CancelCauseFunc{},
	}
}

// begin registers a new run in one critical section: it marks key busy and, when
// cancel is non-nil, records it. admit, when non-nil, runs under the same lock
// before anything is recorded, so a caller's admission barrier (task deletion)
// cannot interleave with the busy check. ok is false when the key was already
// busy or admit rejected the run; admitted reports admit's result (true when
// there is no admit func).
func (r *chatRuns) begin(key string, cancel context.CancelCauseFunc, admit func() bool) (ok, admitted bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if admit != nil && !admit() {
		return false, false
	}
	if r.busy[key] {
		return false, true
	}
	r.busy[key] = true
	if cancel != nil {
		r.cancels[key] = cancel
	}
	return true, true
}

// mark sets key busy without a duplicate check or cancel func. Trigger runs use
// it: every fire gets a brand-new conversation key, and the cancel func is
// registered later by conversationRunContext.
func (r *chatRuns) mark(key string) {
	r.mu.Lock()
	r.busy[key] = true
	r.mu.Unlock()
}

// register records key's cancel func without touching the busy marker. Callers
// that separate "mark busy" from "the run context exists" use it
// (conversationRunContext runs after pgSendConversationMessage marked the key).
func (r *chatRuns) register(key string, cancel context.CancelCauseFunc) {
	r.mu.Lock()
	r.cancels[key] = cancel
	r.mu.Unlock()
}

// end finishes a run: it cancels the run's own context with the turn-finished
// cause, then drops both entries. The cancel func is passed in (not looked up)
// so the run's own context is always cancelled exactly as it was created.
func (r *chatRuns) end(key string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	r.mu.Lock()
	delete(r.busy, key)
	delete(r.cancels, key)
	r.mu.Unlock()
}

// cancel aborts the run registered under key, if any, and reports whether one
// was found. The func is invoked outside the lock: a context cancel func is
// thread-safe and idempotent, and it never calls back into chatRuns.
func (r *chatRuns) cancel(key string, cause error) bool {
	r.mu.Lock()
	cancel := r.cancels[key]
	r.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel(cause)
	return true
}

// running reports whether key has an in-flight run.
func (r *chatRuns) running(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.busy[key]
}

// snapshot copies the busy markers, so a list sees one consistent read instead
// of one lock per item.
func (r *chatRuns) snapshot() map[string]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]bool, len(r.busy))
	for key, busy := range r.busy {
		out[key] = busy
	}
	return out
}

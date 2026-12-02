package agent

import (
	"context"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/sandbox"
)

// ScopeDenials is the per-run record of targets the sandbox egress scope denied.
// ask_operator reads it to tell whether this run is waiting on a Task Scope
// approval, and the panel reopens a paused intent only once the written scope
// permits every recorded host.
type ScopeDenials struct {
	mu    sync.Mutex
	hosts []string
	seen  map[string]bool
}

// Record adds host once, in first-seen order. A nil receiver is a no-op so a
// ctx without run attribution records nothing.
func (d *ScopeDenials) Record(host string) {
	host = strings.TrimSpace(host)
	if d == nil || host == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen == nil {
		d.seen = map[string]bool{}
	}
	if d.seen[host] {
		return
	}
	d.seen[host] = true
	d.hosts = append(d.hosts, host)
}

// Hosts returns a copy of the recorded hosts.
func (d *ScopeDenials) Hosts() []string {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.hosts...)
}

// RecordScopeDenials records every egress-scope denial found in text (a sandbox
// exec result or a WebFetch dial error) on the run's recorder.
func RecordScopeDenials(ctx context.Context, text string) {
	denials := RunInfoFrom(ctx).Denials
	for _, host := range sandbox.ScopeDeniedHosts(text) {
		denials.Record(host)
	}
}

// ScopeDenialsFrom returns the hosts this run has seen denied by the egress
// scope (nil when the run recorded none).
func ScopeDenialsFrom(ctx context.Context) []string {
	return RunInfoFrom(ctx).Denials.Hosts()
}

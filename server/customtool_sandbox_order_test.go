package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// A name under the sandbox scope's domain is still a target the operator has
// not approved: looking it up would carry an agent-chosen label to DNS.
func TestSandboxHTTPToolDoesNotResolveUnapprovedName(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	withSandboxRequiredExecutor(t)
	var mu sync.Mutex
	var seen []string
	agent.SetSandboxPolicyResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, host)
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	})
	t.Cleanup(func() { agent.SetSandboxPolicyResolver(nil) })
	ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
		TaskID: task.ID, ScopeDomains: []string{"example.com"},
	})
	tool := g.s.buildCustomTool(&db.Tool{Key: "sb_unapproved_name", Kind: "http",
		Exec: execJSON(t, map[string]any{"method": "GET", "url": "http://c2vjcmv0.example.com:8080/"})})

	out, isErr := callTool(t, tool, ctx, `{}`, nil)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") {
		t.Fatalf("unapproved in-scope name: error=%v out=%q", isErr, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 0 {
		t.Fatalf("sandbox policy resolved %v before the target was approved", seen)
	}
}

func TestSandboxRedirectCheckGatesBeforeResolving(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("1", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	lookups := 0
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	refused := errors.New("target gate refused the hop")
	check := sandboxRedirectCheck(func(context.Context) *sandbox.EgressPolicy { return pol },
		func(*http.Request, []*http.Request) error { return refused })

	req := httptest.NewRequest("GET", "http://c2vjcmv0.example.com/", nil)
	if err := check(req, nil); !errors.Is(err, refused) {
		t.Fatalf("redirect to an unapproved name: err=%v, want the gate's refusal", err)
	}
	if lookups != 0 {
		t.Fatalf("redirect hop was resolved %d time(s) before the gate decided", lookups)
	}
}

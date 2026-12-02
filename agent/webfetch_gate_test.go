package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// Every agent kind builds its session options through agentEnv.baseOptions, so
// this is the one place the WebFetch target-gate wiring is pinned: the redirect
// policy and the pinned dialer are always installed, and a run whose scope is
// gated turns off the direct (no-proxy) retry, which would leave without the
// proxy. With the gate off, or a run without a scope, the dialer and policy fall
// back to the behaviour of today.
func TestWebFetchGateOptionsFollowScope(t *testing.T) {
	in := func(ctx context.Context) runInput { return runInput{ctx: ctx} }
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		gated bool
	}{
		{"no scope", context.Background(), false},
		{"scope, flag off", intercept.WithTargetScope(context.Background(),
			intercept.TargetScope{TaskID: "7", Enabled: func() bool { return false }}), false},
		{"scope, flag on", intercept.WithTargetScope(context.Background(),
			intercept.TargetScope{TaskID: "7", Enabled: func() bool { return true }}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := agentEnv{proxyAddr: "http://127.0.0.1:18080"}.baseOptions(in(tc.ctx))
			if !opts.EnableWebFetch || opts.WebFetchProxy == "" {
				t.Fatalf("WebFetch not enabled through the recording proxy: %+v", opts)
			}
			if opts.WebFetchCheckRedirect == nil {
				t.Fatal("the WebFetch redirect policy is not installed")
			}
			if opts.WebFetchDialContext == nil {
				t.Fatal("the pinned dialer is not installed")
			}
			if opts.WebFetchDisableDirectRetry != tc.gated {
				t.Fatalf("direct retry disabled = %v, want %v", opts.WebFetchDisableDirectRetry, tc.gated)
			}
		})
	}
}

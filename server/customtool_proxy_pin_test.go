package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Gate on: the tool's own proxy is a target. An approved target URL does not
// let the call reach an unapproved proxy: the proxy is not dialled and a
// request opens on its host:port, recorded without the proxy credentials.
func TestCustomHTTPGatedOwnProxyNotDialed(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, targetHits, host, port := countingServer(t)
	_, proxyHits, _, proxyPort := countingServer(t)
	targetURL := "http://" + host + ":" + port + "/"
	direct := g.s.buildCustomTool(&db.Tool{Key: "probe_own_proxy", Kind: "http", Exec: execJSON(t, map[string]any{"url": targetURL})})
	approveTarget(t, g, task, direct, func() (string, bool) { return callTool(t, direct, gatedCtx(task, 0), `{}`, nil) }, host+":"+port)
	if out, isErr := callTool(t, direct, gatedCtx(task, 0), `{}`, nil); isErr || targetHits.Load() != 1 {
		t.Fatalf("approved direct call: error=%v out=%q", isErr, out)
	}

	proxyKey := "127.0.0.1:" + proxyPort
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_own_proxy", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": targetURL, "proxy": "http://user:pw-secret@" + proxyKey})})
	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, proxyKey) {
		t.Fatalf("unapproved proxy: error=%v out=%q", isErr, out)
	}
	if n := proxyHits.Load(); n != 0 {
		t.Fatalf("unapproved proxy received %d request(s)", n)
	}
	if n := targetHits.Load(); n != 1 {
		t.Fatalf("target received %d request(s), want only the direct one", n)
	}
	_, toolName, input, ok := openTargetRequest(t, g.m.pg, task.ID, proxyKey)
	if !ok || toolName != "probe_own_proxy" || strings.Contains(input, "pw-secret") || strings.Contains(input, "user") {
		t.Fatalf("request on the proxy: ok=%v tool=%q input=%s", ok, toolName, input)
	}
}

// A saved tool's own proxy is a direct hop: the approval pins the addresses it
// resolved, and a proxy name that later answers another address is refused
// instead of being dialled unpinned (DNS rebinding). The tool is saved so the
// manager knows it uses a proxy, as in production.
func TestCustomHTTPOwnProxyHostnameRebindingRefused(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, targetHits, host, port := countingServer(t)
	proxy, proxyHits, _, _ := countingServer(t)
	targetKey := host + ":" + port
	proxyKey := "proxy.example.com:3128"
	res := &countingResolver{answers: map[string][]string{"proxy.example.com": {"203.0.113.7"}}}
	g.m.interceptor.SetResolver(res)
	dialer := newRouteDialer(g)
	dialer.route("203.0.113.7:3128", proxy.Listener.Addr().String())
	tool := &db.Tool{Key: "probe_rebind_proxy", Kind: "http", Description: "probe", Enabled: true,
		Exec: execJSON(t, map[string]any{"url": "http://" + targetKey + "/", "proxy": "http://" + proxyKey})}
	_, _ = g.m.pg.Exec(`DELETE FROM tools WHERE key=$1`, tool.Key)
	if err := g.m.pg.CreateCustomTool(tool); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteCustomTool(tool.Key) })
	built := g.s.buildCustomTool(tool)
	call := func() (string, bool) { return callTool(t, built, gatedCtx(task, 0), `{}`, nil) }

	approveTarget(t, g, task, built, call, targetKey)
	approveTarget(t, g, task, built, call, proxyKey)
	if out, isErr := call(); isErr || !strings.Contains(out, "probe-reached") || proxyHits.Load() != 1 {
		t.Fatalf("approved proxy: error=%v out=%q hits=%d", isErr, out, proxyHits.Load())
	}
	pins, err := g.m.pg.ActiveTargetPins(taskRef(t, task), "proxy.example.com", 3128)
	if err != nil || len(pins) != 1 || pins[0].NameOnlyEffective ||
		len(pins[0].PinnedIPs) != 1 || pins[0].PinnedIPs[0] != "203.0.113.7" {
		t.Fatalf("proxy pin: %+v, %v", pins, err)
	}

	res.set("proxy.example.com", "203.0.113.9")
	beforeTarget, beforeProxy, beforeCalls := targetHits.Load(), proxyHits.Load(), len(dialer.calls())
	out, isErr := call()
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, proxyKey) {
		t.Fatalf("rebound proxy: error=%v out=%q", isErr, out)
	}
	if proxyHits.Load() != beforeProxy || targetHits.Load() != beforeTarget {
		t.Fatalf("rebound proxy was reached: proxy=%d target=%d",
			proxyHits.Load()-beforeProxy, targetHits.Load()-beforeTarget)
	}
	if got := len(dialer.calls()); got != beforeCalls {
		t.Fatalf("dialled %v after the rebind", dialer.calls()[beforeCalls:])
	}
}

// ARTEX_SANDBOX=required with the gate on: a proxy outside the task's egress
// scope is refused by the sandbox before the target gate sees the call, so it
// opens no approval request, on the proxy or on the target.
func TestCustomHTTPProxyRefusedOutsideScope(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, targetHits, host, port := countingServer(t)
	withSandboxRequiredExecutor(t)
	ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
		TaskID: task.ID, ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	targetURL := "http://" + host + ":" + port + "/"
	for _, proxy := range []string{"http://198.51.100.7:3128", "socks5://198.51.100.7:1080"} {
		tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, map[string]any{
			"method": "GET", "url": targetURL, "proxy": proxy,
		})})
		out, isErr := callTool(t, tool, ctx, `{}`, nil)
		if !isErr || !strings.Contains(out, "sandbox http tool blocked: tool proxy") {
			t.Fatalf("out-of-scope proxy %s: error=%v out=%q", proxy, isErr, out)
		}
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("out-of-scope proxy opened %d target request(s)", n)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target reached: hits=%d", targetHits.Load())
	}
}

// ARTEX_SANDBOX=required with the gate on: an in-scope proxy is still a target
// that needs an approval. Once approved, the sandbox and target-gate checks
// both permit it.
func TestSandboxHTTPToolGatesOwnProxy(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, targetHits, host, port := countingServer(t)
	_, proxyHits, _, proxyPort := countingServer(t)
	targetURL := "http://" + host + ":" + port + "/"
	proxyURL := "http://127.0.0.1:" + proxyPort
	targetKey := host + ":" + port
	proxyKey := "127.0.0.1:" + proxyPort
	withSandboxRequiredExecutor(t)
	ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
		TaskID: task.ID, ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	call := func(exec map[string]any) (string, bool) {
		tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, exec)})
		return callTool(t, tool, ctx, `{}`, nil)
	}
	direct := map[string]any{"method": "GET", "url": targetURL}
	directTool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, direct)})
	approveTarget(t, g, task, directTool, func() (string, bool) { return call(direct) }, targetKey)
	before := targetHits.Load()
	proxied := map[string]any{"method": "GET", "url": targetURL, "proxy": proxyURL}
	out, isErr := call(proxied)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, proxyKey) {
		t.Fatalf("required mode, unapproved in-scope proxy: error=%v out=%q", isErr, out)
	}
	if proxyHits.Load() != 0 || targetHits.Load() != before {
		t.Fatalf("unapproved proxy was reached: proxy hits=%d target hits=%d", proxyHits.Load(), targetHits.Load()-before)
	}
	if _, toolName, input, ok := openTargetRequest(t, g.m.pg, task.ID, proxyKey); !ok || toolName != "probe_sb_proxy" || !strings.Contains(input, proxyKey) {
		t.Fatalf("request on the proxy: ok=%v tool=%q input=%s", ok, toolName, input)
	}

	proxyTool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, proxied)})
	approveTarget(t, g, task, proxyTool, func() (string, bool) { return call(proxied) }, proxyKey)
	out, isErr = call(proxied)
	if isErr || !strings.Contains(out, "probe-reached") || proxyHits.Load() != 1 || targetHits.Load() != before {
		t.Fatalf("required mode, approved in-scope proxy: error=%v out=%q proxy hits=%d", isErr, out, proxyHits.Load())
	}
}

// rebindingDNS is the resolver of the sandbox egress policy in these tests. It
// answers approved for name until rebindAfter more lookups have been made (a
// negative rebindAfter never rebinds), then rebound. With gateToo, the lookup
// that first answers rebound also makes the target gate's resolver answer it,
// as a name changing for every resolver at once would.
type rebindingDNS struct {
	mu                      sync.Mutex
	name, approved, rebound string
	rebindAfter             int
	gate                    *countingResolver
	gateToo                 bool
}

func (d *rebindingDNS) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if host != d.name {
		return nil, errors.New("lookup " + host + ": no such host")
	}
	if d.rebindAfter != 0 {
		if d.rebindAfter > 0 {
			d.rebindAfter--
		}
		return []netip.Addr{netip.MustParseAddr(d.approved)}, nil
	}
	if d.gateToo {
		d.gate.set(host, d.rebound)
	}
	return []netip.Addr{netip.MustParseAddr(d.rebound)}, nil
}

func (d *rebindingDNS) rebindAfterLookups(n int, gateToo bool) {
	d.mu.Lock()
	d.rebindAfter, d.gateToo = n, gateToo
	d.mu.Unlock()
}

// proxyCanary counts the requests it receives on addr and answers each one.
func proxyCanary(t *testing.T, addr string) (*atomic.Int32, string) {
	t.Helper()
	hits := new(atomic.Int32)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("CANARY_BODY"))
	}))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return hits, ln.Addr().String()
}

// ARTEX_SANDBOX=required with the gate on: the approved proxy of a custom HTTP
// tool is dialled at the address its approval pinned. The proxy name answers
// the pinned address when the sandbox checks the proxy and when the gate
// approves it, and another address when the sandbox dialer resolves it again
// for the connection. An in-scope rebound address is not dialled, whether the
// gate's own lookup still answers the pinned address or answers the rebound one
// too; an address outside the scope or default-denied stays refused by the
// sandbox; a name that keeps its pinned address connects. A tool without its
// own proxy reaches its approved target as before.
func TestCustomHTTPOwnProxyPinnedAtDial(t *testing.T) {
	const (
		name     = "proxy.example.com"
		approved = "127.0.0.2"
	)
	for _, tc := range []struct {
		name    string
		rebound string // the address the sandbox dialer resolves at the dial
		gateToo bool   // the gate's resolver answers rebound at the dial too
		listen  bool   // a listener waits on rebound to see a misdirected dial
		want    string // "" when the call connects to the approved address
	}{
		{"name keeps the approved address", approved, false, false, ""},
		{"in-scope rebound, gate lookup still pinned", "127.0.0.3", false, true, "TARGET_RESOLVE_FAILED"},
		{"in-scope rebound seen by the gate too", "127.0.0.3", true, true, "TARGET_APPROVAL_PENDING"},
		{"rebound outside the scope", "127.0.0.4", false, true, "egress denied"},
		{"rebound to a default-denied address", "169.254.169.254", false, false, "egress denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateServer(t)
			on := true
			task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
			target, targetHits, host, port := countingServer(t)
			targetKey := host + ":" + port
			approvedHits, approvedAddr := proxyCanary(t, approved+":0")
			_, proxyPort, _ := net.SplitHostPort(approvedAddr)
			reboundHits := new(atomic.Int32)
			if tc.listen {
				reboundHits, _ = proxyCanary(t, net.JoinHostPort(tc.rebound, proxyPort))
			}
			proxyKey := name + ":" + proxyPort
			gateDNS := &countingResolver{answers: map[string][]string{name: {approved}}}
			g.m.interceptor.SetResolver(gateDNS)
			dns := &rebindingDNS{name: name, approved: approved, rebound: tc.rebound, rebindAfter: -1, gate: gateDNS}
			withSandboxRequiredExecutor(t)
			agent.SetSandboxPolicyResolver(dns.lookup)
			t.Cleanup(func() { agent.SetSandboxPolicyResolver(nil) })
			ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
				TaskID: task.ID, ScopeDomains: []string{"example.com"},
				ScopeCIDRs: []string{"127.0.0.1/32", approved + "/32", "127.0.0.3/32"},
			})
			call := func(exec map[string]any) (string, bool) {
				tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy_pin", Kind: "http", Exec: execJSON(t, exec)})
				return callTool(t, tool, ctx, `{}`, nil)
			}
			direct := map[string]any{"method": "GET", "url": target.URL + "/"}
			proxied := map[string]any{"method": "GET", "url": target.URL + "/", "proxy": "http://" + proxyKey}
			directTool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy_pin", Kind: "http", Exec: execJSON(t, direct)})
			proxyTool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy_pin", Kind: "http", Exec: execJSON(t, proxied)})

			approveTarget(t, g, task, directTool, func() (string, bool) { return call(direct) }, targetKey)
			if out, isErr := call(direct); isErr || !strings.Contains(out, "probe-reached") || targetHits.Load() != 1 {
				t.Fatalf("tool without its own proxy: error=%v out=%q target hits=%d", isErr, out, targetHits.Load())
			}
			approveTarget(t, g, task, proxyTool, func() (string, bool) { return call(proxied) }, proxyKey)
			portN, _ := strconv.Atoi(proxyPort)
			pins, err := g.m.pg.ActiveTargetPins(taskRef(t, task), name, portN)
			if err != nil || len(pins) != 1 || len(pins[0].PinnedIPs) != 1 || pins[0].PinnedIPs[0] != approved {
				t.Fatalf("proxy pin: %+v, %v", pins, err)
			}
			if out, isErr := call(proxied); isErr || !strings.Contains(out, "CANARY_BODY") || approvedHits.Load() != 1 {
				t.Fatalf("approved proxy: error=%v out=%q approved hits=%d", isErr, out, approvedHits.Load())
			}

			// The sandbox's scope check of the proxy in runHTTPTool still sees
			// the approved address; the lookup of the dial sees the rebound one.
			dns.rebindAfterLookups(1, tc.gateToo)
			beforeApproved := approvedHits.Load()
			out, isErr := call(proxied)
			if tc.want == "" {
				if isErr || !strings.Contains(out, "CANARY_BODY") || approvedHits.Load() != beforeApproved+1 {
					t.Fatalf("approved address at the dial: error=%v out=%q approved hits=%d", isErr, out, approvedHits.Load()-beforeApproved)
				}
				return
			}
			if n := reboundHits.Load(); n != 0 {
				t.Fatalf("the rebound address %s received %d request(s): error=%v out=%q", tc.rebound, n, isErr, out)
			}
			if !isErr || !strings.Contains(out, tc.want) {
				t.Fatalf("rebound proxy: error=%v out=%q, want %s", isErr, out, tc.want)
			}
			if n := approvedHits.Load() - beforeApproved; n != 0 {
				t.Fatalf("the approved address received %d request(s) after the refusal", n)
			}
		})
	}
}

// ARTEX_SANDBOX=required with the gate on, a tool with use_recording_proxy and
// its own proxy: the call goes through the tool's own proxy while capture is
// off and no global proxy is set. The operator sets a global proxy after the
// call's transport is built (httpToolTransportHook). The call keeps the proxy
// it chose, checked and built its transport for, and the dial of that proxy
// stays pinned: when the name answers another in-scope address at the dial,
// that address gets nothing and the call fails closed.
func TestCustomHTTPOwnProxyStaysPinnedWhenOperatorProxyChangesMidCall(t *testing.T) {
	const (
		name     = "proxy.example.com"
		approved = "127.0.0.2"
		rebound  = "127.0.0.3"
	)
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	target, _, host, port := countingServer(t)
	targetKey := host + ":" + port
	approvedHits, approvedAddr := proxyCanary(t, approved+":0")
	_, proxyPort, _ := net.SplitHostPort(approvedAddr)
	reboundHits, _ := proxyCanary(t, net.JoinHostPort(rebound, proxyPort))
	proxyKey := name + ":" + proxyPort
	gateDNS := &countingResolver{answers: map[string][]string{name: {approved}}}
	g.m.interceptor.SetResolver(gateDNS)
	dns := &rebindingDNS{name: name, approved: approved, rebound: rebound, rebindAfter: -1, gate: gateDNS}
	withSandboxRequiredExecutor(t)
	agent.SetSandboxPolicyResolver(dns.lookup)
	t.Cleanup(func() { agent.SetSandboxPolicyResolver(nil) })
	ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
		TaskID: task.ID, ScopeDomains: []string{"example.com"},
		ScopeCIDRs: []string{"127.0.0.1/32", approved + "/32", rebound + "/32"},
	})
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy_flip", Kind: "http", Exec: execJSON(t, map[string]any{
		"method": "GET", "url": target.URL + "/", "proxy": "http://" + proxyKey, "use_recording_proxy": true,
	})})
	call := func() (string, bool) { return callTool(t, tool, ctx, `{}`, nil) }
	approveTarget(t, g, task, tool, call, targetKey)
	approveTarget(t, g, task, tool, call, proxyKey)
	if out, isErr := call(); isErr || !strings.Contains(out, "CANARY_BODY") || approvedHits.Load() != 1 {
		t.Fatalf("approved proxy: error=%v out=%q approved hits=%d", isErr, out, approvedHits.Load())
	}

	// The sandbox's scope check of the proxy still sees the approved address;
	// the lookup of the dial sees the rebound one.
	dns.rebindAfterLookups(1, false)
	changes := 0
	httpToolTransportHook = func() {
		changes++
		g.m.mu.Lock()
		g.m.globalProxy = "http://192.0.2.10:3128"
		g.m.mu.Unlock()
	}
	t.Cleanup(func() {
		httpToolTransportHook = nil
		g.m.mu.Lock()
		g.m.globalProxy = ""
		g.m.mu.Unlock()
	})
	out, isErr := call()
	httpToolTransportHook = nil
	if changes != 1 {
		t.Fatalf("the operator state changed %d times during the call, want 1", changes)
	}
	if n := reboundHits.Load(); n != 0 {
		t.Fatalf("the rebound address %s received %d request(s) after the operator state changed: error=%v out=%q", rebound, n, isErr, out)
	}
	if !isErr || !strings.Contains(out, "TARGET_RESOLVE_FAILED") {
		t.Fatalf("rebound proxy after the operator state changed: error=%v out=%q, want TARGET_RESOLVE_FAILED", isErr, out)
	}
	if n := approvedHits.Load(); n != 1 {
		t.Fatalf("the approved address received %d request(s), want 1", n)
	}
}

// ARTEX_SANDBOX=required with the gate on, a tool with its own approved proxy.
// The operator switches the task's gate off after the call's transport is built
// (httpToolTransportHook). In the first case the gate is switched back on
// before the connection, by the sandbox lookup of the dial, which answers
// another in-scope address: the dial still goes through the gate's pinned
// dialer, so the rebound address gets nothing and the call fails closed. In the
// second case the gate stays off: the proxy is dialled at the address the
// sandbox allowed, as with the gate off.
func TestCustomHTTPOwnProxyStaysPinnedWhenGateFlipsMidCall(t *testing.T) {
	const (
		name     = "proxy.example.com"
		approved = "127.0.0.2"
		rebound  = "127.0.0.3"
	)
	for _, tc := range []struct {
		name   string
		backOn bool   // the gate is switched back on at the dial
		want   string // the refusal, "" when the call reaches the rebound address
	}{
		{"gate back on at the dial", true, "TARGET_RESOLVE_FAILED"},
		{"gate still off at the dial", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateServer(t)
			on := true
			task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
			target, _, host, port := countingServer(t)
			targetKey := host + ":" + port
			approvedHits, approvedAddr := proxyCanary(t, approved+":0")
			_, proxyPort, _ := net.SplitHostPort(approvedAddr)
			reboundHits, _ := proxyCanary(t, net.JoinHostPort(rebound, proxyPort))
			proxyKey := name + ":" + proxyPort
			gateDNS := &countingResolver{answers: map[string][]string{name: {approved}}}
			g.m.interceptor.SetResolver(gateDNS)
			dns := &rebindingDNS{name: name, approved: approved, rebound: rebound, rebindAfter: -1, gate: gateDNS}
			var dialLookups atomic.Int32
			var gateAtDial atomic.Bool
			lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
				addrs, err := dns.lookup(ctx, host)
				if err == nil && addrs[0].String() == rebound {
					if tc.backOn {
						task.targetGate.Store(true)
					}
					dialLookups.Add(1)
					gateAtDial.Store(task.targetGate.Load())
				}
				return addrs, err
			}
			withSandboxRequiredExecutor(t)
			agent.SetSandboxPolicyResolver(lookup)
			t.Cleanup(func() { agent.SetSandboxPolicyResolver(nil) })
			ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
				TaskID: task.ID, ScopeDomains: []string{"example.com"},
				ScopeCIDRs: []string{"127.0.0.1/32", approved + "/32", rebound + "/32"},
			})
			tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_gate_flip", Kind: "http", Exec: execJSON(t, map[string]any{
				"method": "GET", "url": target.URL + "/", "proxy": "http://" + proxyKey,
			})})
			call := func() (string, bool) { return callTool(t, tool, ctx, `{}`, nil) }
			approveTarget(t, g, task, tool, call, targetKey)
			approveTarget(t, g, task, tool, call, proxyKey)
			if out, isErr := call(); isErr || !strings.Contains(out, "CANARY_BODY") || approvedHits.Load() != 1 {
				t.Fatalf("approved proxy: error=%v out=%q approved hits=%d", isErr, out, approvedHits.Load())
			}

			// The sandbox's scope check of the proxy in runHTTPTool still sees
			// the approved address, with the gate on; the lookup of the dial
			// sees the rebound one.
			dns.rebindAfterLookups(1, false)
			changes := 0
			httpToolTransportHook = func() {
				changes++
				task.targetGate.Store(false)
			}
			t.Cleanup(func() { httpToolTransportHook = nil })
			out, isErr := call()
			httpToolTransportHook = nil
			if changes != 1 || dialLookups.Load() != 1 || gateAtDial.Load() != tc.backOn {
				t.Fatalf("gate switched off %d time(s) after the transport was built, %d dial lookup(s), gate on at the dial %v: want 1, 1, %v",
					changes, dialLookups.Load(), gateAtDial.Load(), tc.backOn)
			}
			if tc.want == "" {
				if isErr || !strings.Contains(out, "CANARY_BODY") || reboundHits.Load() != 1 {
					t.Fatalf("gate off at the dial: error=%v out=%q rebound hits=%d, want the address the sandbox allowed", isErr, out, reboundHits.Load())
				}
			} else {
				if n := reboundHits.Load(); n != 0 {
					t.Fatalf("with the gate on at the dial, the rebound address %s received %d request(s): error=%v out=%q", rebound, n, isErr, out)
				}
				if !isErr || !strings.Contains(out, tc.want) {
					t.Fatalf("rebound proxy with the gate back on: error=%v out=%q, want %s", isErr, out, tc.want)
				}
			}
			if n := approvedHits.Load(); n != 1 {
				t.Fatalf("the approved address received %d request(s), want 1", n)
			}
		})
	}
}

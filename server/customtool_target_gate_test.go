package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// Step 1.8: the targets the custom tools render. The hook reads the parameters
// of a custom tool, not the URL or the command they produce: the tool runs the
// gate on what it is about to run.

// countingServer is an HTTP server on 127.0.0.1 that counts the requests it
// receives. Its host:port is an IP literal: the gate never resolves it.
func countingServer(t *testing.T) (srv *httptest.Server, hits *atomic.Int64, host, port string) {
	t.Helper()
	hits = &atomic.Int64{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("probe-reached"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err = net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	return srv, hits, host, port
}

// gatedCtx is the context of a worker tool call of task: its approval scope
// with the given wait bound.
func gatedCtx(task *Task, wait time.Duration) context.Context {
	ctx := intercept.WithTaskContext(context.Background(), task.ID, "worker", nil)
	return intercept.WithTargetScope(ctx, task.targetScope(wait))
}

func execJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// callTool runs a custom tool the way the harness does and returns its text.
func callTool(t *testing.T, tool actool.CoreTool, ctx context.Context, input string, tc *actool.ToolContext) (string, bool) {
	t.Helper()
	res, err := tool.Call(ctx, json.RawMessage(input), tc)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	return res.Flatten(), res.IsError
}

// openTargetRequest returns the open target request of the task on key.
func openTargetRequest(t *testing.T, pg *db.DB, taskID, key string) (id int64, toolName, toolInput string, ok bool) {
	t.Helper()
	err := pg.QueryRow(`SELECT id, tool_name, tool_input::text FROM intercept_pending
WHERE task_id=$1 AND status='pending' AND target_key=$2`, taskID, key).Scan(&id, &toolName, &toolInput)
	if err != nil {
		return 0, "", "", false
	}
	return id, toolName, toolInput, true
}

func targetRowCount(t *testing.T, pg *db.DB, taskID string) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND (decision_source='target' OR target_key IS NOT NULL)`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// countingResolver answers from a table and counts every lookup.
type countingResolver struct {
	mu      sync.Mutex
	answers map[string][]string
	n       int
}

func (r *countingResolver) Name() string { return "counting" }

func (r *countingResolver) LookupIPs(_ context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	var out []netip.Addr
	for _, ip := range r.answers[host] {
		out = append(out, netip.MustParseAddr(ip))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no answer for %s", host)
	}
	return out, nil
}

func (r *countingResolver) set(host string, ips ...string) {
	r.mu.Lock()
	r.answers[host] = ips
	r.mu.Unlock()
}

func (r *countingResolver) lookups() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n
}

// waitUntil polls cond until it holds or the deadline passes.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A custom http tool is gated on the URL it renders, whether the target comes
// from a parameter (here split over two parameters, so the hook reads no
// target in them) or is written in the template. Nothing is sent before an
// approval; an approval lets both through; a revoked pin asks again.
func TestCustomHTTPRenderedTargetGated(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	pg := g.m.pg
	srv, hits, host, port := countingServer(t)
	key := net.JoinHostPort(host, port)
	dot := strings.LastIndexByte(host, '.')

	rendered := g.s.buildCustomTool(&db.Tool{Key: "probe_http", Kind: "http",
		Schema: json.RawMessage(`{"type":"object","properties":{"last":{"type":"string"},"port":{"type":"string"}}}`),
		Exec:   execJSON(t, map[string]any{"method": "GET", "url": "http://" + host[:dot+1] + "{last}:{port}/rendered"})})
	params := fmt.Sprintf(`{"last":%q,"port":%q}`, host[dot+1:], port)
	fixed := g.s.buildCustomTool(&db.Tool{Key: "probe_fixed", Kind: "http",
		Exec: execJSON(t, map[string]any{"method": "GET", "url": srv.URL + "/fixed"})})
	// The hook cannot see either target: neither input names one.
	for _, in := range []struct{ tool, input string }{{"probe_http", params}, {"probe_fixed", `{}`}} {
		if got := intercept.ExtractTargets(in.tool, []byte(in.input)); len(got) != 0 {
			t.Fatalf("%s: the hook reads %+v; the test needs a target only the rendering shows", in.tool, got)
		}
	}

	// The template's own URL, wait bound 0: blocked at once, nothing sent, the
	// request open with the rendered URL as its input.
	out, isErr := callTool(t, fixed, gatedCtx(task, 0), `{}`, nil)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, key) || hits.Load() != 0 {
		t.Fatalf("hard-coded URL: error=%v out=%q hits=%d", isErr, out, hits.Load())
	}
	id, toolName, toolInput, ok := openTargetRequest(t, pg, task.ID, key)
	if !ok || toolName != "probe_fixed" || !strings.Contains(toolInput, srv.URL+"/fixed") {
		t.Fatalf("request row: ok=%v tool=%q input=%s", ok, toolName, toolInput)
	}

	// The rendered URL names the same host and port: the call attaches to the
	// open request and waits. One click lets it through.
	type result struct {
		out   string
		isErr bool
	}
	done := make(chan result, 1)
	go func() {
		res, err := rendered.Call(gatedCtx(task, 30*time.Second), json.RawMessage(params), nil)
		if err != nil {
			done <- result{err.Error(), true}
			return
		}
		done <- result{res.Flatten(), res.IsError}
	}()
	time.Sleep(300 * time.Millisecond)
	if hits.Load() != 0 {
		t.Fatal("the rendered URL was fetched before the approval")
	}
	if n := targetRowCount(t, pg, task.ID); n != 1 {
		t.Fatalf("%d target rows, want the one request", n)
	}
	if code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"allowed"}`); code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	select {
	case r := <-done:
		if r.isErr || !strings.Contains(r.out, "probe-reached") || hits.Load() != 1 {
			t.Fatalf("after the approval: error=%v out=%q hits=%d", r.isErr, r.out, hits.Load())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the waiting call did not end after the approval")
	}
	if out, isErr := callTool(t, fixed, gatedCtx(task, 0), `{}`, nil); isErr || hits.Load() != 2 {
		t.Fatalf("pinned, hard-coded URL: error=%v out=%q hits=%d", isErr, out, hits.Load())
	}

	// Revoked: the next call asks again and sends nothing.
	pins, err := pg.ListTargetPins(taskRef(t, task))
	if err != nil || len(pins) != 1 || pins[0].Host != host || fmt.Sprint(pins[0].Port) != port {
		t.Fatalf("pins = %+v, %v", pins, err)
	}
	if code, _ := g.do(t, "POST", fmt.Sprintf("/api/tasks/%s/target-pins/%d/revoke", task.ID, pins[0].ID), ""); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	out, isErr = callTool(t, rendered, gatedCtx(task, 0), params, nil)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || hits.Load() != 2 {
		t.Fatalf("revoked: error=%v out=%q hits=%d", isErr, out, hits.Load())
	}
	if again, toolName, _, ok := openTargetRequest(t, pg, task.ID, key); !ok || again == id || toolName != "probe_http" {
		t.Fatalf("after the revoke: open request %d (ok=%v, tool %q), want a new one", again, ok, toolName)
	}

	// A URL whose target cannot be read is blocked, never sent.
	broken := g.s.buildCustomTool(&db.Tool{Key: "probe_broken", Kind: "http",
		Schema: json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"}}}`),
		Exec:   execJSON(t, map[string]any{"url": "http://{host}/x"})})
	out, isErr = callTool(t, broken, gatedCtx(task, 0), `{"host":"a b"}`, nil)
	if !isErr || !strings.Contains(out, "TARGET_GATE_UNAVAILABLE") {
		t.Fatalf("unreadable URL: error=%v out=%q", isErr, out)
	}
}

// A custom command tool is gated on the command it renders, with a target
// written in the template or formed by a parameter inside a host name. The
// command does not run before an approval.
func TestCustomCommandRenderedTargetGated(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	pg := g.m.pg
	res := &countingResolver{answers: map[string][]string{"api.example.com": {"198.51.100.7"}}}
	g.m.interceptor.SetResolver(res)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	ran := func() bool {
		_, err := os.Stat(marker)
		return err == nil
	}

	fixed := g.s.buildCustomTool(&db.Tool{Key: "probe_cmd_fixed", Kind: "command",
		Exec: execJSON(t, map[string]any{"command": "echo reached > '" + marker + "' && : http://198.51.100.7:8080/"})})
	glued := g.s.buildCustomTool(&db.Tool{Key: "probe_cmd", Kind: "command",
		Schema: json.RawMessage(`{"type":"object","properties":{"sub":{"type":"string"}}}`),
		Exec:   execJSON(t, map[string]any{"command": "echo reached > '" + marker + "' && : http://{sub}.example.com:8080/"})})
	if got := intercept.ExtractTargets("probe_cmd", []byte(`{"sub":"api"}`)); len(got) != 0 {
		t.Fatalf("the hook reads %+v; the test needs a target only the rendering shows", got)
	}
	tc := &actool.ToolContext{WorkingDir: dir}

	for _, c := range []struct {
		name  string
		tool  actool.CoreTool
		input string
		key   string
	}{
		{"template", fixed, `{}`, "198.51.100.7:8080"},
		{"parameter inside the host", glued, `{"sub":"api"}`, "api.example.com:8080"},
	} {
		out, isErr := callTool(t, c.tool, gatedCtx(task, 0), c.input, tc)
		if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || ran() {
			t.Fatalf("%s: error=%v out=%q ran=%v, want a block before the command runs", c.name, isErr, out, ran())
		}
		id, toolName, _, ok := openTargetRequest(t, pg, task.ID, c.key)
		if !ok || toolName != c.tool.Name() {
			t.Fatalf("%s: no open request on %s for %s", c.name, c.key, c.tool.Name())
		}
		if code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"allowed"}`); code != 200 {
			t.Fatalf("%s: decide: %d %v", c.name, code, body)
		}
		if out, isErr := callTool(t, c.tool, gatedCtx(task, 0), c.input, tc); isErr || !ran() {
			t.Fatalf("%s, approved: error=%v out=%q ran=%v", c.name, isErr, out, ran())
		}
		_ = os.Remove(marker)
	}
	if res.lookups() == 0 {
		t.Fatal("the name formed by the parameter was never resolved")
	}
}

// A script tool's code can name a target, and the hook read only the call's
// parameters. In a gated task the script text is gated like the command tool's
// rendered command: an unapproved target refuses the call before the script
// runs. With the gate off the same script runs as before (GHSA-8g8c part 3).
func TestCustomScriptRenderedTargetGated(t *testing.T) {
	if detectPython() == "" {
		t.Skip("python3 unavailable")
	}
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	off := g.newTask(t, db.TaskCreateOptions{})
	_, hits, host, port := countingServer(t)
	key := net.JoinHostPort(host, port)

	code := "import urllib.request\n" +
		"opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n" +
		"print(opener.open('http://" + key + "/script', timeout=20).read().decode())\n"
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_script", Kind: "script", Exec: execJSON(t, map[string]any{"code": code})})
	// The gate sees no target in the call: only the parameters reach the hook.
	if got := intercept.ExtractTargets("probe_script", []byte(`{}`)); len(got) != 0 {
		t.Fatalf("the hook reads %+v; the test needs a target only the stored code names", got)
	}

	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, key) || hits.Load() != 0 {
		t.Fatalf("gated script: error=%v out=%q hits=%d, want a refusal before the script runs", isErr, out, hits.Load())
	}
	if _, _, _, ok := openTargetRequest(t, g.m.pg, task.ID, key); !ok {
		t.Fatal("the gate did not open a request for the target the script names")
	}

	// Gate off: the same script reaches its target, with no row and no block.
	out, isErr = callTool(t, tool, gatedCtx(off, 0), `{}`, nil)
	if isErr || !strings.Contains(out, "probe-reached") || hits.Load() != 1 {
		t.Fatalf("gate-off script: error=%v out=%q hits=%d, want the request sent", isErr, out, hits.Load())
	}
	if n := targetRowCount(t, g.m.pg, off.ID); n != 0 {
		t.Fatalf("%d target rows for the gate-off task, want none", n)
	}
}

// The custom-tool test endpoint is the operator's own action (D14): it has no
// approval scope, so the gate is not on there, whatever the tasks say.
func TestCustomToolTestEndpointUngated(t *testing.T) {
	g := newGateServer(t)
	on := true
	g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, hits, host, port := countingServer(t)
	before := 0
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE decision_source='target' OR target_key IS NOT NULL`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"kind":"http","exec":{"url":"http://%s:{port}/test"},"params":{"port":%q}}`, host, port)
	code, out := g.do(t, "POST", "/api/tools/custom/test", body)
	if code != 200 || out["is_error"] != false || !strings.Contains(fmt.Sprint(out["output"]), "probe-reached") || hits.Load() != 1 {
		t.Fatalf("http: %d %v hits=%d", code, out, hits.Load())
	}
	code, out = g.do(t, "POST", "/api/tools/custom/test", `{"kind":"command","exec":{"command":": http://198.51.100.7:8080/ && echo ran-ungated"}}`)
	if code != 200 || !strings.Contains(fmt.Sprint(out["output"]), "ran-ungated") {
		t.Fatalf("command: %d %v", code, out)
	}
	after := 0
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE decision_source='target' OR target_key IS NOT NULL`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("the test endpoint wrote %d target rows", after-before)
	}
}

// A task with the gate off (the default) runs as before: the custom tools
// reach their targets, and the gate writes no row and resolves no name.
func TestGateOffTaskIsUnchanged(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	res := &countingResolver{answers: map[string][]string{"localhost": {"127.0.0.1"}}}
	g.m.interceptor.SetResolver(res)
	_, hits, _, port := countingServer(t)

	httpTool := g.s.buildCustomTool(&db.Tool{Key: "probe_http", Kind: "http",
		Schema: json.RawMessage(`{"type":"object","properties":{"port":{"type":"string"}}}`),
		Exec:   execJSON(t, map[string]any{"url": "http://localhost:{port}/c"})})
	if out, isErr := callTool(t, httpTool, gatedCtx(task, intercept.DefaultTargetWaitBound), fmt.Sprintf(`{"port":%q}`, port), nil); isErr || !strings.Contains(out, "probe-reached") {
		t.Fatalf("custom http tool: error=%v out=%q", isErr, out)
	}
	cmdTool := g.s.buildCustomTool(&db.Tool{Key: "probe_cmd", Kind: "command",
		Exec: execJSON(t, map[string]any{"command": ": http://localhost:" + port + "/ && echo ran-gate-off"})})
	if out, isErr := callTool(t, cmdTool, gatedCtx(task, intercept.DefaultTargetWaitBound), `{}`, &actool.ToolContext{WorkingDir: t.TempDir()}); isErr || !strings.Contains(out, "ran-gate-off") {
		t.Fatalf("custom command tool: error=%v out=%q", isErr, out)
	}

	if hits.Load() != 1 {
		t.Fatalf("%d requests reached the server, want 1", hits.Load())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
	if n := res.lookups(); n != 0 {
		t.Fatalf("%d lookups, want none", n)
	}
}

// The rendered URL of a custom http tool meets the asset block rules on the
// URL it renders, and a deny at the hook still decides before the tool runs.
func TestRenderedTargetRulesAndUnchangedOrder(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	pg, ic := g.m.pg, g.m.interceptor
	_, hits, host, port := countingServer(t)
	res := &countingResolver{answers: map[string][]string{"api.example.com": {host}}}
	ic.SetResolver(res)

	prior, err := ic.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ic.SetEnabledTools(prior) })
	if err := ic.SetEnabledTools(append(slices.Clone(prior), "probe_http")); err != nil {
		t.Fatal(err)
	}
	const sentinel = "RED_RENDERED_DENY_PROBE"
	rule, err := pg.CreateInterceptRule("rendered deny probe", "tool_input", "string", sentinel, "deny", "", 1000000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteInterceptRule(rule.ID)
		ic.Invalidate()
	})
	ic.Invalidate()

	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_http", Kind: "http",
		Schema: json.RawMessage(`{"type":"object","properties":{"sub":{"type":"string"},"note":{"type":"string"}}}`),
		Exec:   execJSON(t, map[string]any{"url": "http://{sub}.example.com:" + port + "/deny"})})
	// The deny rule sees the call's parameters at the hook: the tool never runs.
	blocked, _, _ := task.Guard.Hooks().PreToolUse(gatedCtx(task, 0), "probe_http",
		[]byte(`{"sub":"api","note":"`+sentinel+`"}`))
	if !blocked {
		t.Fatal("the deny rule did not stop the call at the hook")
	}
	if n, rows := res.lookups(), targetRowCount(t, pg, task.ID); n != 0 || rows != 0 || hits.Load() != 0 {
		t.Fatalf("after the deny: %d lookups, %d target rows, %d requests sent; want none", n, rows, hits.Load())
	}

	// The next call names no sentinel: the tool runs the gate on its rendered URL.
	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{"sub":"api"}`, nil)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || hits.Load() != 0 {
		t.Fatalf("rendered target: error=%v out=%q hits=%d", isErr, out, hits.Load())
	}
	key := "api.example.com:" + port
	var id int64
	waitUntil(t, "the request for the rendered target", func() bool {
		var ok bool
		id, _, _, ok = openTargetRequest(t, pg, task.ID, key)
		return ok
	})
	if code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"denied"}`); code != 200 {
		t.Fatalf("deny: %d %v", code, body)
	}
}

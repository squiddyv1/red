package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeRunner struct {
	mu   sync.Mutex
	reqs []sandbox.ExecRequest
	err  error
	resp *sandbox.ExecResponse
}

func (f *fakeRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return sandbox.ExecResponse{}, f.err
	}
	if f.resp != nil {
		return *f.resp, nil
	}
	return sandbox.ExecResponse{ExitCode: 0, Stdout: "ran:" + strings.Join(req.Argv, " ")}, nil
}

func withRequiredSandbox(t *testing.T, fr SandboxRunner, onUnavailable func(string, error)) {
	t.Helper()
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: fr, OnUnavailable: onUnavailable})
	t.Cleanup(func() { SetSandboxExecutor(prev) })
}

// The SDK's Bash tool is wrapped by DefaultTools: in required mode it must run
// through the runner with the workspace-relative cwd and never locally.
func TestDefaultToolsBashRoutesThroughSandbox(t *testing.T) {
	fr := &fakeRunner{}
	withRequiredSandbox(t, fr, nil)

	var bash actool.CoreTool
	for _, tool := range DefaultTools() {
		if tool.Name() == "Bash" {
			bash = tool
			break
		}
	}
	if bash == nil {
		t.Fatal("Bash missing from DefaultTools")
	}
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:  "42",
		TaskDir: "/data/tasks/42",
	})
	in, _ := json.Marshal(map[string]any{"command": "id", "timeout_ms": 5000})
	res, err := bash.Call(ctx, in, &actool.ToolContext{WorkingDir: "/data/tasks/42/i3"})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "ran:bash -c id") {
		t.Fatalf("Bash result = %q", res.Flatten())
	}
	if len(fr.reqs) != 1 {
		t.Fatalf("runner calls = %d, want 1", len(fr.reqs))
	}
	if fr.reqs[0].Workdir != "/data/tasks/42/i3" || fr.reqs[0].TimeoutMS != 5000 {
		t.Fatalf("runner request = %+v", fr.reqs[0])
	}
}

// Without task sandbox metadata the tool fails closed: there is no local
// fallback in required mode.
func TestBashSandboxFailsClosedWithoutRunInfo(t *testing.T) {
	fr := &fakeRunner{}
	withRequiredSandbox(t, fr, nil)
	var bash actool.CoreTool
	for _, tool := range DefaultTools() {
		if tool.Name() == "Bash" {
			bash = tool
		}
	}
	in, _ := json.Marshal(map[string]any{"command": "id"})
	res, err := bash.Call(context.Background(), in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "missing task sandbox context") {
		t.Fatalf("Bash without run info = %q, want a fail-closed error", res.Flatten())
	}
	if len(fr.reqs) != 0 {
		t.Fatalf("runner was called without run info: %+v", fr.reqs)
	}
}

// A runner outage must invoke the pause callback, which the engine wires to
// Pause.
func TestBashSandboxReportsUnavailable(t *testing.T) {
	fr := &fakeRunner{err: fmt.Errorf("%w: dial", sandbox.ErrRunnerUnavailable)}
	var paused string
	withRequiredSandbox(t, fr, func(taskID string, _ error) { paused = taskID })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "42", TaskDir: "/data/tasks/42"})
	if _, err := ExecInSandbox(ctx, []string{"bash", "-c", "id"}, "", 1000, nil); !errors.Is(err, sandbox.ErrRunnerUnavailable) {
		t.Fatalf("ExecInSandbox = %v, want ErrRunnerUnavailable", err)
	}
	if paused != "42" {
		t.Fatalf("paused = %q, want 42", paused)
	}
}

func TestContainerWorkdirMapping(t *testing.T) {
	cases := []struct{ taskDir, wd, want string }{
		{"/data/tasks/1", "/data/tasks/1", "/data/tasks/1"},
		{"/data/tasks/1", "/data/tasks/1/i2", "/data/tasks/1/i2"},
		{"/data/tasks/1", "/data/tasks/1/i2/sub", "/data/tasks/1/i2/sub"},
		{"/data/tasks/1/", "/data/tasks/1/i2", "/data/tasks/1/i2"},
		{"/data/tasks/1", "/etc", "/workspace"},
		{"/data/tasks/1", "/data/tasks/10/i2", "/workspace"},
		{"/data/tasks/1", "/data/tasks/1/../10", "/workspace"},
		{"/data/tasks/1", "", "/workspace"},
	}
	for _, tc := range cases {
		if got := containerWorkdir(tc.taskDir, tc.wd); got != tc.want {
			t.Errorf("containerWorkdir(%q,%q) = %q, want %q", tc.taskDir, tc.wd, got, tc.want)
		}
	}
}

// The WebFetch dialer in required mode must refuse an address outside the task
// scope before any connection is made, and dial the pinned IP when it is inside.
func TestSandboxScopeDialContextBlocksAndAllows(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	blocked, err := sandbox.NewEgressPolicy("t", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialBlocked := sandboxScopeDialContext(func() *sandbox.EgressPolicy { return blocked }, nil)
	if conn, err := dialBlocked(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", port)); err == nil {
		conn.Close()
		t.Fatal("dialer allowed a loopback address with an empty scope")
	}

	allowed, err := sandbox.NewEgressPolicy("t", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialAllowed := sandboxScopeDialContext(func() *sandbox.EgressPolicy { return allowed }, nil)
	conn, err := dialAllowed(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatalf("scoped dial failed: %v", err)
	}
	conn.Close()
}

// A sandbox exec that prints an egress-scope denial must record the target on
// the run so ask_operator can tell the operator what to approve.
func TestSandboxRecordsScopeDenialFromExecOutput(t *testing.T) {
	cases := []struct {
		name string
		text string
		host string
	}{
		{
			name: "domain",
			text: `curl: egress denied: domain "api.example.test" is not in task scope (approve target in Task Scope)`,
			host: "api.example.test",
		},
		{
			name: "ip",
			text: `curl: egress denied: IP 10.200.5.2 is not in task scope CIDRs (approve target in Task Scope)`,
			host: "10.200.5.2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fr := &fakeRunner{resp: &sandbox.ExecResponse{ExitCode: 1, Stderr: tc.text}}
			withRequiredSandbox(t, fr, nil)
			ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42, IntentID: 9})
			ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "42", TaskDir: "/data/tasks/42"})
			if _, err := ExecInSandbox(ctx, []string{"bash", "-c", "curl"}, "", 1000, nil); err != nil {
				t.Fatal(err)
			}
			got := ScopeDenialsFrom(ctx)
			if len(got) != 1 || got[0] != tc.host {
				t.Fatalf("recorded denials = %v, want [%s]", got, tc.host)
			}
		})
	}
}

// A WebFetch dial refused by the egress scope must record the target too.
func TestSandboxRecordsScopeDenialFromWebFetch(t *testing.T) {
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7})
	blocked, err := sandbox.NewEgressPolicy("t", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	dial := sandboxScopeDialContext(func() *sandbox.EgressPolicy { return blocked }, nil)
	if conn, err := dial(ctx, "tcp", "127.0.0.1:8080"); err == nil {
		conn.Close()
		t.Fatal("dialer allowed a loopback address with an empty scope")
	}
	got := ScopeDenialsFrom(ctx)
	if len(got) != 1 || got[0] != "127.0.0.1" {
		t.Fatalf("recorded denials = %v, want [127.0.0.1]", got)
	}
}

func hasString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// A run's egress scope must be read at the moment of use, not frozen when the
// context is built: an operator approval that adds a domain after the run
// started has to reach ExecInSandbox and the WebFetch policy, and a revocation
// that removes one has to stop granting it.
func TestSandboxRunInfoLiveScope(t *testing.T) {
	fr := &fakeRunner{}
	withRequiredSandbox(t, fr, nil)

	var mu sync.Mutex
	domains := []string{"first.example.test"}
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:  "42",
		TaskDir: "/data/tasks/42",
		Scope: func() ([]string, []string) {
			mu.Lock()
			defer mu.Unlock()
			return append([]string(nil), domains...), nil
		},
	})

	if _, err := ExecInSandbox(ctx, []string{"bash", "-c", "id"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if got := fr.reqs[len(fr.reqs)-1].ScopeDomains; len(got) != 1 || got[0] != "first.example.test" {
		t.Fatalf("runner scope = %v, want [first.example.test]", got)
	}
	if pol := EgressPolicyForRun(ctx); !hasString(pol.Domains, "first.example.test") {
		t.Fatalf("policy = %v, want first.example.test", pol.Domains)
	}

	// Operator approves a second row and revokes the first mid-run.
	mu.Lock()
	domains = []string{"second.example.test"}
	mu.Unlock()
	if _, err := ExecInSandbox(ctx, []string{"bash", "-c", "id"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	got := fr.reqs[len(fr.reqs)-1].ScopeDomains
	if !hasString(got, "second.example.test") || hasString(got, "first.example.test") {
		t.Fatalf("runner scope after approval/revocation = %v, want only second.example.test", got)
	}
	if pol := EgressPolicyForRun(ctx); !hasString(pol.Domains, "second.example.test") || hasString(pol.Domains, "first.example.test") {
		t.Fatalf("policy after approval/revocation = %v, want only second.example.test", pol.Domains)
	}
}

// EgressPolicyForRun builds the policy from the context only; a run without
// metadata gets none (the caller then leaves the dialer unchanged).
func TestEgressPolicyForRun(t *testing.T) {
	if EgressPolicyForRun(context.Background()) != nil {
		t.Fatal("policy built without run info")
	}
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "7",
		ScopeDomains: []string{"example.test"},
		ScopeCIDRs:   []string{"203.0.113.0/24"},
	})
	pol := EgressPolicyForRun(ctx)
	if pol == nil || len(pol.Domains) != 1 || len(pol.CIDRs) != 1 {
		t.Fatalf("policy = %+v", pol)
	}
}

// runnerFunc adapts a function to SandboxRunner.
type runnerFunc func(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)

func (f runnerFunc) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return f(ctx, taskID, req)
}

// A cancelled run (or a deadline) says nothing about runner health: it must not
// reach the runner when it is already done, and must not pause the task.
func TestExecInSandboxCancellationDoesNotPause(t *testing.T) {
	for _, before := range []bool{true, false} {
		name := "during"
		if before {
			name = "before"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			fr := runnerFunc(func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
				calls++
				cancel()
				return sandbox.ExecResponse{}, sandbox.ErrRunnerUnavailable
			})
			paused := 0
			withRequiredSandbox(t, fr, func(string, error) { paused++ })
			if before {
				cancel()
			}
			ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "1"})
			if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil {
				t.Fatal("cancellation returned success")
			}
			if before && calls != 0 {
				t.Fatal("an already-cancelled run reached the runner")
			}
			if paused != 0 {
				t.Fatalf("a cancelled run paused the task %d time(s)", paused)
			}
		})
	}
}

// The planner and the worker name their task in the Bash environment so the
// local kill switch still finds a process that leaves the task directory.
func TestTaskBashEnvNamesTask(t *testing.T) {
	env := taskBashEnv("http://127.0.0.1:18080", "", 42)
	want := ExecTaskEnv + "=42"
	found := false
	for _, kv := range env {
		if kv == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("task Bash env missing %q: %v", want, env)
	}
	for _, kv := range taskBashEnv("", "", 0) {
		if strings.HasPrefix(kv, ExecTaskEnv+"=") {
			t.Fatalf("a task-less run names a task: %q", kv)
		}
	}
}

// A run without task sandbox metadata is a programming/run-state error, not a
// runner outage: the operator must not be sent to debug a healthy runner.
func TestExecInSandboxMissingContextIsNotUnavailable(t *testing.T) {
	fr := &fakeRunner{}
	withRequiredSandbox(t, fr, func(string, error) { t.Error("missing context paused the task") })
	_, err := ExecInSandbox(context.Background(), []string{"true"}, "", 1000, nil)
	if err == nil || !strings.Contains(err.Error(), "missing task sandbox context") {
		t.Fatalf("ExecInSandbox error = %v, want the missing-context error", err)
	}
	if sandbox.IsUnavailable(err) {
		t.Fatalf("missing sandbox context reported as a runner outage: %v", err)
	}
	if len(fr.reqs) != 0 {
		t.Fatal("a run without sandbox context reached the runner")
	}
}

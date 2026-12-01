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
}

func (f *fakeRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return sandbox.ExecResponse{}, f.err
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
	dialBlocked := sandboxScopeDialContext(blocked, nil)
	if conn, err := dialBlocked(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", port)); err == nil {
		conn.Close()
		t.Fatal("dialer allowed a loopback address with an empty scope")
	}

	allowed, err := sandbox.NewEgressPolicy("t", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialAllowed := sandboxScopeDialContext(allowed, nil)
	conn, err := dialAllowed(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatalf("scoped dial failed: %v", err)
	}
	conn.Close()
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

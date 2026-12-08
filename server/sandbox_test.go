package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type stubSandboxClient struct {
	mu       sync.Mutex
	health   sandbox.HealthResponse
	healthEr error
	execResp sandbox.ExecResponse
	execErr  error
	execFn   func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error)
	execs    []sandbox.ExecRequest
	kills    []string
	deletes  []string
}

func (c *stubSandboxClient) Health(context.Context) (sandbox.HealthResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.health, c.healthEr
}

func (c *stubSandboxClient) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	c.mu.Lock()
	c.execs = append(c.execs, req)
	fn := c.execFn
	resp, err := c.execResp, c.execErr
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, taskID, req)
	}
	return resp, err
}

func (c *stubSandboxClient) Kill(_ context.Context, taskID string) (sandbox.KillResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kills = append(c.kills, taskID)
	return sandbox.KillResponse{Killed: true}, nil
}

func (c *stubSandboxClient) Delete(_ context.Context, taskID string) (sandbox.DeleteResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deletes = append(c.deletes, taskID)
	return sandbox.DeleteResponse{Deleted: true}, nil
}

func installSandboxStub(t *testing.T, ex *agent.SandboxExecutor) {
	t.Helper()
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(ex)
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
}

func TestSandboxRequiredRoutesBashAndPausesWhenRunnerDown(t *testing.T) {
	stub := &stubSandboxClient{
		health:   sandbox.HealthResponse{OK: true, Docker: true},
		execResp: sandbox.ExecResponse{ExitCode: 0, Stdout: "uid=10001(exec)\n"},
	}
	var pausedTask string
	installSandboxStub(t, &agent.SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: stub,
		OnUnavailable: func(taskID string, _ error) {
			pausedTask = taskID
		},
	})

	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:       "77",
		TaskDir:      "/app/data/tasks/77",
		ScopeDomains: []string{"example.test"},
	})
	resp, err := agent.ExecInSandbox(ctx, []string{"bash", "-c", "id"}, "/app/data/tasks/77/i1", 30000, []string{"FOO=bar", "ARTEX_SECRET_KEY=leaked"})
	if err != nil || !strings.Contains(resp.Stdout, "10001") {
		t.Fatalf("ExecInSandbox = %+v err=%v", resp, err)
	}
	if len(stub.execs) != 1 || stub.execs[0].Workdir != "/app/data/tasks/77/i1" {
		t.Fatalf("unexpected runner request: %+v", stub.execs)
	}
	if _, leaked := stub.execs[0].Env["ARTEX_SECRET_KEY"]; leaked {
		t.Fatalf("ARTEX_SECRET_KEY leaked into runner env: %+v", stub.execs[0].Env)
	}

	// A failed runner must fail closed and trigger the pause callback.
	stub.execErr = sandbox.ErrRunnerUnavailable
	if _, err := agent.ExecInSandbox(ctx, []string{"bash", "-c", "id"}, "", 30000, nil); !errors.Is(err, sandbox.ErrRunnerUnavailable) {
		t.Fatalf("expected ErrRunnerUnavailable, got %v", err)
	}
	if pausedTask != "77" {
		t.Fatalf("pausedTask = %q, want 77", pausedTask)
	}
}

func TestSandboxRequiredRefusesTaskStartWhenRunnerDown(t *testing.T) {
	stub := &stubSandboxClient{healthEr: sandbox.ErrRunnerUnavailable}
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: stub}
	if err := s.checkSandboxReady(context.Background()); err == nil {
		t.Fatal("checkSandboxReady succeeded when the runner was unavailable")
	}
	// Docker unreachable is a refusal too.
	stub2 := &stubSandboxClient{health: sandbox.HealthResponse{OK: false, Docker: false}}
	s2 := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: stub2}
	if err := s2.checkSandboxReady(context.Background()); !errors.Is(err, sandbox.ErrDockerUnavailable) {
		t.Fatalf("docker-down readiness = %v, want ErrDockerUnavailable", err)
	}
	// Off mode never blocks.
	if err := (&Server{sandboxMode: sandbox.ModeOff}).checkSandboxReady(context.Background()); err != nil {
		t.Fatalf("off mode readiness = %v", err)
	}

	// Engine.Pause kills the sandbox task instead of scanning local processes.
	e := NewEngine(nil)
	e.SetSandbox(stub, sandbox.ModeRequired, "/app/data")
	e.Pause("88", agent.AbortPausedByUser)
	if len(stub.kills) != 1 || stub.kills[0] != "88" {
		t.Fatalf("Engine.Pause did not call runner.Kill: %+v", stub.kills)
	}
	if p := e.IsPaused("88"); !p {
		t.Fatal("Engine.Pause did not mark the task paused")
	}
}

func TestSandboxModeDefaultsToRequired(t *testing.T) {
	t.Setenv(sandbox.EnvSandboxMode, "")
	if m, err := sandbox.ModeFromEnv(); err != nil || m != sandbox.ModeRequired {
		t.Fatalf("ModeFromEnv() = %q %v, want required", m, err)
	}
	t.Setenv(sandbox.EnvSandboxMode, "off")
	if m, err := sandbox.ModeFromEnv(); err != nil || m != sandbox.ModeOff {
		t.Fatalf("ModeFromEnv(off) = %q %v", m, err)
	}
	t.Setenv(sandbox.EnvSandboxMode, "bogus")
	if _, err := sandbox.ModeFromEnv(); err == nil {
		t.Fatal("ModeFromEnv accepted an invalid mode")
	}
}

func TestSandboxOffLogsLoudBanner(t *testing.T) {
	out := captureLog(t, func() { LogSandboxOffBanner() })
	for _, want := range []string{"SANDBOX IS OFF", "ARTEX_SANDBOX=off", "DEGRADED MODE"} {
		if !strings.Contains(out, want) {
			t.Errorf("LogSandboxOffBanner missing %q:\n%s", want, out)
		}
	}
}

func TestSandboxCustomCommandRoutesThroughRunner(t *testing.T) {
	stub := &stubSandboxClient{execResp: sandbox.ExecResponse{ExitCode: 0, Stdout: "sandboxed-custom-cmd"}}
	installSandboxStub(t, &agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub})

	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: stub}
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:  "99",
		TaskDir: "/app/data/tasks/99",
	})
	spec, _ := json.Marshal(commandExec{Command: "echo {{arg}}"})
	res, err := s.runCommandTool(ctx, "my_tool", spec, map[string]any{"arg": "hi"}, &actool.ToolContext{WorkingDir: "/app/data/tasks/99"})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "sandboxed-custom-cmd") {
		t.Fatalf("runCommandTool = %+v err=%v", res, err)
	}
	if len(stub.execs) != 1 || stub.execs[0].Argv[0] != "bash" || !strings.Contains(stub.execs[0].Argv[2], "echo") {
		t.Fatalf("custom command did not route through the runner: %+v", stub.execs)
	}
}

// TestTaskSandboxRunInfoOnlyApprovedScope proves the egress allowlist comes
// from operator-approved rows only, and that an approved company expands to its
// operator-approved company_scope rules but not to attributed assets (the agent
// can write assets). Agent-written scope must never widen egress.
func TestTaskSandboxRunInfoOnlyApprovedScope(t *testing.T) {
	g := newGateServer(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	scopeDom := "corp-" + suffix + ".example.com"
	rootDom := "extra-" + suffix + ".example.com"
	subDom := "api." + rootDom
	compID, _, _, _, _, err := g.m.pg.Companies().CreateCompanyWithScope(
		"Sandbox Co "+suffix, "",
		[]db.ScopeInput{
			{Kind: "domain", Value: scopeDom},
			{Kind: "cidr", Value: "198.51.100.0/24"},
		}, "test", true)
	if err != nil {
		t.Fatalf("CreateCompanyWithScope: %v", err)
	}
	t.Cleanup(func() { _ = g.m.pg.Companies().DeleteCompany(compID) })
	if _, err := g.m.pg.Exec(`INSERT INTO assets(type, domain, root_domain, ip, company_id, last_seen) VALUES ('subdomain', $1, $2, '203.0.113.42', $3, now())`, subDom, rootDom, compID); err != nil {
		t.Fatalf("insert company asset: %v", err)
	}

	task := g.newTask(t, db.TaskCreateOptions{CompanyIDs: []int64{compID}})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	// Coverage-only agent scope must not appear in the allowlist.
	if _, err := g.m.Assets().AddAgentScope(taskID, "subdomain", "agent-only-"+suffix+".example.com", "agent widened", "agent"); err != nil {
		t.Fatal(err)
	}

	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	domJoined := strings.Join(info.ScopeDomains, ",")
	cidrJoined := strings.Join(info.ScopeCIDRs, ",")
	if !strings.Contains(domJoined, scopeDom) {
		t.Fatalf("approved company domain %q missing from ScopeDomains=%v", scopeDom, info.ScopeDomains)
	}
	if !strings.Contains(cidrJoined, "198.51.100.0/24") {
		t.Fatalf("approved company CIDR %q missing from ScopeCIDRs=%v", "198.51.100.0/24", info.ScopeCIDRs)
	}
	// Attributed assets are not promoted: a worker can write them, so a host
	// needs its own operator-approved company or task scope rule.
	for _, asset := range []string{subDom, rootDom} {
		if strings.Contains(domJoined, asset) {
			t.Fatalf("attributed asset domain %q reached ScopeDomains=%v", asset, info.ScopeDomains)
		}
	}
	if strings.Contains(cidrJoined, "203.0.113.42") {
		t.Fatalf("attributed asset IP reached ScopeCIDRs=%v", info.ScopeCIDRs)
	}
	if strings.Contains(domJoined, "agent-only-"+suffix) {
		t.Fatalf("agent scope widened sandbox egress: %v", info.ScopeDomains)
	}

	// An unapproved company table would grant nothing: a task without approved
	// scope gets an empty allowlist (deny all).
	unscoped := g.newTask(t, db.TaskCreateOptions{})
	empty := taskSandboxRunInfo(g.m.pg, t.TempDir(), unscoped.ID)
	if len(empty.ScopeDomains) != 0 || len(empty.ScopeCIDRs) != 0 {
		t.Fatalf("task without approved scope has egress: %+v", empty)
	}
}

// TestSandboxCustomScriptToolAvoidsArgvE2BIG stages a large script and JSON
// parameters as workspace files rather than argv and cleans them up.
func TestSandboxCustomScriptToolAvoidsArgvE2BIG(t *testing.T) {
	taskDir := t.TempDir()
	largeCode := "# " + strings.Repeat("A", 256*1024) + "\nprint('OK')\n"
	largeParams := []byte(`{"blob":"` + strings.Repeat("B", 256*1024) + `"}`)

	var capturedReq sandbox.ExecRequest
	var stagedScriptBytes, stagedParamsBytes int
	fake := &stubSandboxClient{
		execFn: func(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			capturedReq = req
			if len(req.Argv) >= 6 {
				pPath := filepath.Join(taskDir, strings.TrimPrefix(req.Argv[len(req.Argv)-2], "/workspace/"))
				sPath := filepath.Join(taskDir, strings.TrimPrefix(req.Argv[len(req.Argv)-1], "/workspace/"))
				if raw, err := os.ReadFile(pPath); err == nil {
					stagedParamsBytes = len(raw)
				}
				if raw, err := os.ReadFile(sPath); err == nil {
					stagedScriptBytes = len(raw)
				}
			}
			return sandbox.ExecResponse{ExitCode: 0, Stdout: "OK\n"}, nil
		},
	}
	installSandboxStub(t, &agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: fake})

	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:  "script-e2big",
		TaskDir: taskDir,
	})
	resp, err := execScriptInSandbox(ctx, "big_tool", largeCode, largeParams, taskDir, 30000, nil)
	if err != nil {
		t.Fatalf("execScriptInSandbox failed: %v", err)
	}
	if resp.ExitCode != 0 {
		t.Fatalf("unexpected exit code %d", resp.ExitCode)
	}
	totalArgvBytes := 0
	for _, a := range capturedReq.Argv {
		totalArgvBytes += len(a)
	}
	if totalArgvBytes > 1024 {
		t.Fatalf("argv too large (%d bytes): script/params leaked into argv", totalArgvBytes)
	}
	if stagedScriptBytes != len(largeCode) || stagedParamsBytes != len(largeParams) {
		t.Fatalf("staged sizes: script=%d/%d params=%d/%d", stagedScriptBytes, len(largeCode), stagedParamsBytes, len(largeParams))
	}
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("staged files left behind: %d entries", len(entries))
	}
}

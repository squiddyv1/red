//go:build unix

package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// envNames parses the output of `env` into a map of variable name to value.
func envNames(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && k != "" && !strings.ContainsAny(k, " \t") {
			m[k] = v
		}
	}
	return m
}

// installShimForTest installs the Bash PATH shim around this test binary and
// restores PATH and ARTEX_EXEC_BASH afterwards. The shim re-executes this binary,
// so TestMain routes it before the test suite (see testmain_test.go).
func installShimForTest(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", os.Getenv("PATH"))
	t.Setenv(envExecBash, os.Getenv(envExecBash))
	if err := InstallAgentEnvShim(ExecPrivilege{}); err != nil {
		t.Fatalf("install the agent environment shim: %v", err)
	}
	shimDir := strings.Split(os.Getenv("PATH"), string(os.PathListSeparator))[0]
	t.Cleanup(func() { os.RemoveAll(shimDir) })
}

// TestBashToolGetsAllowlistedEnv runs the real Bash tool (Norma starts bash by
// name, as in production) with a server environment that holds a canary and known
// secrets. The child must see the allowlisted environment only, keep what the
// caller passes on purpose, and a nested shell must keep what the agent exported.
func TestBashToolGetsAllowlistedEnv(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is needed for the Bash tool")
	}
	t.Setenv("ARTEX_AGENT_ENV_CANARY", "canary-value")
	t.Setenv("OPENAI_API_KEY", "sk-canary")
	t.Setenv("ARTEX_SECRET_KEY", "c2VjcmV0LWtleS1jYW5hcnk=")
	t.Setenv("ARTEX_PG_DSN", "postgres://artex:pw@db.internal/artex")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-canary")
	installShimForTest(t)

	command := "env; AGENT_SET=1 bash -c 'echo NESTED=$AGENT_SET'"
	in, _ := json.Marshal(map[string]string{"command": command})
	res, err := actool.NewBash().Call(context.Background(), in, &actool.ToolContext{
		WorkingDir: t.TempDir(),
		Env:        []string{"HTTP_PROXY=http://127.0.0.1:9"},
	})
	if err != nil {
		t.Fatalf("Bash: %v", err)
	}
	out := res.Flatten()
	names := envNames(out)
	for _, k := range []string{"ARTEX_AGENT_ENV_CANARY", "OPENAI_API_KEY", "ARTEX_SECRET_KEY", "ARTEX_PG_DSN", "AWS_SECRET_ACCESS_KEY"} {
		if v, ok := names[k]; ok {
			t.Errorf("%s reached the Bash child as %q", k, v)
		}
	}
	for _, k := range []string{"PATH", "HTTP_PROXY", "PAGER"} {
		if _, ok := names[k]; !ok {
			t.Errorf("%s is missing from the Bash child environment:\n%s", k, out)
		}
	}
	if !strings.Contains(out, "NESTED=1") {
		t.Errorf("a nested shell lost the variable the agent set:\n%s", out)
	}
}

// TestMCPStdioShimGetsAllowlistedEnv hands a stdio MCP command the same environment
// Norma does (the server environment plus the configured variables) through the
// command shim, and checks what the server would run sees.
func TestMCPStdioShimGetsAllowlistedEnv(t *testing.T) {
	t.Setenv("ARTEX_AGENT_ENV_CANARY", "canary-value")
	t.Setenv("ARTEX_PG_DSN", "postgres://artex:pw@db.internal/artex")

	policy := agentEnvPolicy{Enabled: true}
	command, args, err := agentEnvCommand(policy, "env", nil)
	if err != nil {
		t.Fatal(err)
	}
	env := withAgentEnvKeep(policy, map[string]string{"MCP_TOKEN": "configured"})
	cmd := exec.Command(command, args...)
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	names := envNames(string(out))
	for _, k := range []string{"ARTEX_AGENT_ENV_CANARY", "ARTEX_PG_DSN", envExecKeep} {
		if _, ok := names[k]; ok {
			t.Errorf("%s reached the MCP stdio child", k)
		}
	}
	if names["MCP_TOKEN"] != "configured" {
		t.Errorf("the configured MCP_TOKEN did not cross:\n%s", out)
	}
	if _, ok := names["PATH"]; !ok {
		t.Error("PATH is missing from the MCP stdio child")
	}
}

// execPythonEnvProbe prints the environment of a custom tool child.
const execPythonEnvProbe = `import os
for k, v in os.environ.items():
    print(k + "=" + v)
`

// TestCustomToolGetsAllowlistedEnv starts the custom script tool with the policy
// on: it sees the allowlist, the session proxy env and its TOOL_* parameters, and
// no server secret; with the policy off it inherits the server environment.
func TestCustomToolGetsAllowlistedEnv(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is needed for the custom-tool path")
	}
	t.Setenv("ARTEX_AGENT_ENV_CANARY", "canary-value")
	t.Setenv("ARTEX_PG_DSN", "postgres://artex:pw@db.internal/artex")

	out, err := execPython(context.Background(), py, "probe", execPythonEnvProbe,
		map[string]any{"x": "1"}, t.TempDir(),
		[]string{"HTTP_PROXY=http://127.0.0.1:9"}, 30*time.Second, agentEnvPolicy{Enabled: true}, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	names := envNames(out)
	for _, k := range []string{"ARTEX_AGENT_ENV_CANARY", "ARTEX_PG_DSN"} {
		if _, ok := names[k]; ok {
			t.Errorf("%s reached the custom tool child:\n%s", k, out)
		}
	}
	for k, want := range map[string]string{"TOOL_X": "1", "HTTP_PROXY": "http://127.0.0.1:9"} {
		if names[k] != want {
			t.Errorf("%s=%q, want %q:\n%s", k, names[k], want, out)
		}
	}
	if _, ok := names["PATH"]; !ok {
		t.Error("PATH is missing from the custom tool child")
	}

	// The policy is the gate: disabled, the child inherits the server environment.
	out, err = execPython(context.Background(), py, "probe", execPythonEnvProbe,
		nil, t.TempDir(), nil, 30*time.Second, agentEnvPolicy{}, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	if names := envNames(out); names["ARTEX_AGENT_ENV_CANARY"] != "canary-value" {
		t.Errorf("with the policy off the custom tool must inherit the server environment:\n%s", out)
	}
}

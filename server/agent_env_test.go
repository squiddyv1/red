package server

import (
	"strings"
	"testing"
)

// The allowlist keeps the named and prefixed variables and the extra names, and
// drops everything else: secrets under known and unknown names alike.
func TestAgentEnvAllowlist(t *testing.T) {
	env := []string{
		"PATH=/usr/bin", "LANG=C.UTF-8", "LC_ALL=C", "HTTP_PROXY=http://127.0.0.1:8788",
		"SSL_CERT_FILE=/ca.pem", "PLAYWRIGHT_BROWSERS_PATH=/pw", envExecBash + "=/usr/bin/bash",
		"ARTEX_PG_DSN=postgres://artex:pw@postgres/artex", "OPENAI_API_KEY=sk-x",
		"MY_COMPANY_TOKEN=t0k3n", "ARTEX_NOISE_PROFILE=quiet", "MCP_TOKEN=abc",
		envExecKeep + "=MCP_TOKEN", "malformed", "=empty-name",
	}
	got := strings.Join(filterAgentEnv(env, map[string]bool{"MCP_TOKEN": true}), "|")
	want := strings.Join([]string{
		"PATH=/usr/bin", "LANG=C.UTF-8", "LC_ALL=C", "HTTP_PROXY=http://127.0.0.1:8788",
		"SSL_CERT_FILE=/ca.pem", "PLAYWRIGHT_BROWSERS_PATH=/pw", envExecBash + "=/usr/bin/bash",
		"MCP_TOKEN=abc",
	}, "|")
	if got != want {
		t.Fatalf("filterAgentEnv =\n%s\nwant\n%s", got, want)
	}
	for _, k := range secretEnv {
		if agentEnvAllowed(k) {
			t.Errorf("secret variable %s is on the allowlist", k)
		}
	}
}

// withAgentEnvKeep names the configured variables for the command shim, and copies
// its argument. A disabled policy leaves the map as is.
func TestWithAgentEnvKeep(t *testing.T) {
	env := map[string]string{"B_TOKEN": "2", "A_TOKEN": "1"}
	got := withAgentEnvKeep(agentEnvPolicy{Enabled: true}, env)
	if got[envExecKeep] != "A_TOKEN,B_TOKEN" || got["A_TOKEN"] != "1" || got["B_TOKEN"] != "2" || len(got) != 3 {
		t.Fatalf("withAgentEnvKeep = %v", got)
	}
	if _, ok := env[envExecKeep]; ok {
		t.Fatal("withAgentEnvKeep changed its argument")
	}
	if got := withAgentEnvKeep(agentEnvPolicy{}, env); len(got) != 2 || got[envExecKeep] != "" {
		t.Fatalf("a disabled policy must leave the env as is: %v", got)
	}
	if got := withAgentEnvKeep(agentEnvPolicy{Enabled: true}, nil); got != nil {
		t.Fatalf("no configured env: %v", got)
	}
}

// agentProcessEnv filters only when the policy is enabled.
func TestAgentProcessEnv(t *testing.T) {
	t.Setenv("ARTEX_AGENT_ENV_CANARY", "canary")
	has := func(env []string) bool {
		for _, kv := range env {
			if strings.HasPrefix(kv, "ARTEX_AGENT_ENV_CANARY=") {
				return true
			}
		}
		return false
	}
	if !has(agentProcessEnv(agentEnvPolicy{})) {
		t.Fatal("with the policy disabled the server environment is passed as before")
	}
	if has(agentProcessEnv(agentEnvPolicy{Enabled: true})) {
		t.Fatal("an agent process must not inherit a variable outside the allowlist")
	}
	env := agentProcessEnv(agentEnvPolicy{Enabled: true})
	if len(env) == 0 {
		t.Fatal("the allowlisted environment must not be empty")
	}
	hasPath := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			hasPath = true
		}
	}
	if !hasPath {
		t.Fatal("PATH must cross")
	}
}

// agentEnvCommand wraps a stdio MCP command in the shim only when the policy is on.
func TestAgentEnvCommand(t *testing.T) {
	command, args, err := agentEnvCommand(agentEnvPolicy{}, "npx", []string{"server"})
	if err != nil || command != "npx" || strings.Join(args, " ") != "server" {
		t.Fatalf("disabled policy: %q %q %v", command, args, err)
	}
	command, args, err = agentEnvCommand(agentEnvPolicy{Enabled: true}, "npx", []string{"server"})
	if err != nil {
		t.Fatal(err)
	}
	want := agentEnvShimArg + " -- npx server"
	if command == "" || strings.Join(args, " ") != want {
		t.Fatalf("enabled policy: %q %q, want the command shim, args %q", command, args, want)
	}
}

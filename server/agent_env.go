package server

import (
	"os"
	"sort"
	"strings"
)

// Environment of agent processes.
//
// A process an agent can start — Bash, the interactive shell, a custom command or
// script tool, a stdio MCP server — must not inherit the server's environment.
// ScrubSecretEnv removes the known startup secrets, but it is a deny list: a
// credential under any other name (one an operator or an image adds) would still
// reach the agent. When the policy below is enabled the environment of those
// processes is rebuilt from this fixed allowlist instead, so nothing outside it
// crosses, whatever its name.
//
// What the caller passes on purpose still crosses: the proxy environment of the
// agent's shell (agent.proxyEnv), a custom tool's TOOL_* parameters, and the
// variables configured for an MCP server, which the command shim keeps because
// connectMCP names them in the keep list. A nested shell is not filtered again:
// the shim marks the environment it rebuilt.

// agentEnvPolicy is whether agent processes get the allowlisted environment. The
// zero value keeps the previous behavior (children inherit the server's
// environment) so tests and library callers are unaffected; the binary enables it
// with WithAgentEnv.
type agentEnvPolicy struct {
	Enabled bool
}

const (
	// envExecBash is the real bash path the PATH shim execs.
	envExecBash = "ARTEX_EXEC_BASH"
	// envExecSealed marks an environment the shim already rebuilt, so a nested
	// shell the agent starts keeps what the agent exported into it.
	envExecSealed = "ARTEX_EXEC_SEALED"
	// envExecKeep lists, comma-separated, the names the command shim keeps besides
	// the allowlist: the configured environment of an MCP stdio server. It is not
	// kept itself, so it does not reach the MCP process.
	envExecKeep = "ARTEX_EXEC_KEEP"
	// envExecUID and envExecGID name the executor identity the Bash PATH shim
	// drops to; envExecHome is the executor's home (execpriv_unix.go).
	envExecUID  = "ARTEX_EXEC_UID"
	envExecGID  = "ARTEX_EXEC_GID"
	envExecHome = "ARTEX_EXEC_HOME"
)

// agentEnvShimArg is the argv marker of the command shim:
// artex __artex-agent-env -- <command> <args...>.
const agentEnvShimArg = "__artex-agent-env"

// agentEnvNames are the server variables an agent process keeps: the search path,
// the home and locale, the temp directory, the non-interactive defaults, the proxy
// and CA trust variables the agents pass to their shells, the browser location of
// the image, and the shim's own non-secret variables.
var agentEnvNames = nameSet(
	"PATH", "HOME", "XDG_CACHE_HOME",
	"LANG", "LANGUAGE", "TERM", "TZ", "TMPDIR",
	"PAGER", "GIT_PAGER", "SYSTEMD_PAGER", "DEBIAN_FRONTEND",
	"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
	"ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY",
	"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS",
	"PLAYWRIGHT_BROWSERS_PATH",
	envExecBash, envExecSealed, envExecUID, envExecGID, envExecHome,
)

// agentEnvPrefixes are kept by prefix: the locale categories.
var agentEnvPrefixes = []string{"LC_"}

func nameSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// agentEnvAllowed reports whether a variable name crosses to an agent process.
func agentEnvAllowed(name string) bool {
	if agentEnvNames[name] {
		return true
	}
	for _, p := range agentEnvPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// filterAgentEnv returns the entries of env an agent process keeps: the allowlisted
// names and the names in keep, in their order. Malformed entries are dropped.
func filterAgentEnv(env []string, keep map[string]bool) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		if agentEnvAllowed(name) || keep[name] {
			out = append(out, kv)
		}
	}
	return out
}

// agentProcessEnv is the base environment of a custom tool: the allowlist when the
// policy is enabled, the server's environment otherwise.
func agentProcessEnv(p agentEnvPolicy) []string {
	if !p.Enabled {
		return os.Environ()
	}
	return filterAgentEnv(os.Environ(), nil)
}

// agentEnvCommand returns the command line for a stdio MCP server: the command
// itself, or the server binary in shim mode when the policy is enabled. The MCP
// client starts its command with exec.Command and inherits the server's
// environment, so the shim is what rebuilds it.
func agentEnvCommand(p agentEnvPolicy, command string, args []string) (string, []string, error) {
	if !p.Enabled {
		return command, args, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	out := []string{agentEnvShimArg, "--", command}
	return self, append(out, args...), nil
}

// agentClientCommand returns the command line for a stdio MCP server: the plain
// command, the environment shim when the policy is enabled, or the drop shim when
// the executor identity is on (which rebuilds the environment too).
func agentClientCommand(env agentEnvPolicy, p ExecPrivilege, command string, args []string) (string, []string, error) {
	if p.Enabled {
		return execDropCommand(p, command, args)
	}
	return agentEnvCommand(env, command, args)
}

// withAgentEnvKeep names the configured variables of an MCP server in the command
// shim's keep list, so the shim passes them through; it copies the map. With the
// policy disabled or no configured variables the map is returned as is.
func withAgentEnvKeep(p agentEnvPolicy, env map[string]string) map[string]string {
	if !p.Enabled || len(env) == 0 {
		return env
	}
	names := make([]string, 0, len(env))
	out := make(map[string]string, len(env)+1)
	for k, v := range env {
		names = append(names, k)
		out[k] = v
	}
	sort.Strings(names)
	out[envExecKeep] = strings.Join(names, ",")
	return out
}

// WithAgentEnv gives agent processes the fixed allowlisted environment (see
// agent_env.go). The binary sets it; without it children inherit the server's
// environment as before.
func WithAgentEnv() Option {
	return func(s *Server) { s.agentEnv = agentEnvPolicy{Enabled: true} }
}

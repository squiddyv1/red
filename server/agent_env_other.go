//go:build !unix

package server

// Without a Unix exec there is no PATH shim and no command wrapper: the allowlist
// still applies to the processes ARTEX starts itself (agentProcessEnv), but Bash
// and stdio MCP servers, started by Norma, keep the server's environment.

// InstallAgentEnvShim does nothing on this platform.
func InstallAgentEnvShim(p ExecPrivilege) error { return nil }

// RunAgentEnvShimIfRequested does nothing: no shim is ever installed here.
func RunAgentEnvShimIfRequested(argv []string) {}

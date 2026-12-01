//go:build unix

package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// The agent environment shims. Norma starts Bash and the interactive shell itself
// (exec.Command("bash")), and the MCP stdio client starts its command itself, so
// neither can be handed an environment by ARTEX. Both are routed through this
// binary instead:
//
//   - InstallAgentEnvShim puts a symlink named bash to the server binary first on
//     PATH and records the real bash in ARTEX_EXEC_BASH. The shim rebuilds the
//     environment from the allowlist and execs the real bash, keeping the PID and
//     process group the task manager tracks.
//   - A stdio MCP command is started as artex __artex-agent-env -- <command>; the
//     same shim rebuilds the environment (plus the configured names) and execs the
//     command.
//
// Only the environment is rebuilt here. The identity drop (exec uid/gid) belongs to
// the executor identity work and hooks into the same two shims.

// sealAgentEnv rebuilds the environment of the calling process, a shim about to
// become an agent process, from the allowlist plus the names in ARTEX_EXEC_KEEP.
func sealAgentEnv() error {
	keep := map[string]bool{}
	for _, n := range strings.Split(os.Getenv(envExecKeep), ",") {
		if n = strings.TrimSpace(n); n != "" {
			keep[n] = true
		}
	}
	env := filterAgentEnv(os.Environ(), keep)
	os.Clearenv()
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return os.Setenv(envExecSealed, "1")
}

// InstallAgentEnvShim makes Bash, the interactive shell and background tasks run
// with the allowlisted environment: Norma starts them with exec.Command("bash"),
// which takes the environment from the server, so a symlink named bash to this
// binary is placed first on PATH. The shim (RunAgentEnvShimIfRequested) rebuilds
// the environment and execs the real bash, which keeps the PID and process group
// that Norma tracks.
func InstallAgentEnvShim() error {
	realBash, err := exec.LookPath("bash")
	if err != nil {
		return fmt.Errorf("bash is needed for the agent shell: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate the server binary: %w", err)
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return fmt.Errorf("resolve the server binary: %w", err)
	}
	dir, err := os.MkdirTemp("", "artex-agent-env-")
	if err != nil {
		return fmt.Errorf("create the shim directory: %w", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	if err := os.Symlink(self, filepath.Join(dir, "bash")); err != nil {
		return fmt.Errorf("create the bash shim: %w", err)
	}
	if err := os.Setenv(envExecBash, realBash); err != nil {
		return err
	}
	return os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// RunAgentEnvShimIfRequested makes the process an environment shim when it was
// started as one: as bash through the PATH shim, or as artex __artex-agent-env for
// an MCP stdio command. It exits or execs the target; it returns only for an
// ordinary start.
func RunAgentEnvShimIfRequested(argv []string) {
	if len(argv) == 0 {
		return
	}
	if filepath.Base(argv[0]) == "bash" && os.Getenv(envExecBash) != "" {
		runBashEnvShim(argv)
	}
	if len(argv) >= 2 && argv[1] == agentEnvShimArg {
		runCommandEnvShim(argv[2:])
	}
}

// runBashEnvShim rebuilds the environment and execs the real bash. A shell the
// agent starts from its own shell is not filtered again: ARTEX_EXEC_SEALED says
// the environment was already rebuilt, so what the agent exported crosses there.
func runBashEnvShim(argv []string) {
	if os.Getenv(envExecSealed) == "" {
		if err := sealAgentEnv(); err != nil {
			shimFail(err)
		}
	}
	shimExec(os.Getenv(envExecBash), argv)
}

// runCommandEnvShim handles: -- <command> <args...>.
func runCommandEnvShim(args []string) {
	if len(args) < 2 || args[0] != "--" {
		shimFail(fmt.Errorf("command shim needs -- <command> [args]"))
	}
	target := args[1]
	if !strings.Contains(target, "/") {
		resolved, err := exec.LookPath(target)
		if err != nil {
			shimFail(fmt.Errorf("command %q: %w", target, err))
		}
		target = resolved
	}
	if err := sealAgentEnv(); err != nil {
		shimFail(err)
	}
	shimExec(target, args[1:])
}

// shimExec replaces the process with target. It returns only on failure, and then
// the shim stops: a command must never run with the server's environment by
// mistake.
func shimExec(target string, argv []string) {
	err := syscall.Exec(target, argv, os.Environ())
	shimFail(fmt.Errorf("exec %s: %w", target, err))
}

func shimFail(err error) {
	fmt.Fprintf(os.Stderr, "artex: agent process not started: %v\n", err)
	os.Exit(126)
}

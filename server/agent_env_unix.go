//go:build unix

package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// The agent process shims. Norma starts Bash and the interactive shell itself
// (exec.Command("bash")), and the MCP stdio client starts its command itself, so
// neither can be handed an environment or a credential by ARTEX. Both are routed
// through this binary instead:
//
//   - InstallAgentEnvShim puts a symlink named bash to the server binary first on
//     PATH and records the real bash in ARTEX_EXEC_BASH. The shim rebuilds the
//     environment from the allowlist, drops to the executor identity when the
//     privilege drop is on (execpriv.go), and execs the real bash, keeping the PID
//     and process group the task manager tracks.
//   - A stdio MCP command is started as artex __artex-agent-env -- <command>, or as
//     artex __artex-exec-drop <uid> <gid> -- <command> when the drop is on; the same
//     shim rebuilds the environment (plus the configured names) and drops.
//
// The environment part is agent_env.go; the identity part is execpriv_unix.go.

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
// with the allowlisted environment, and — when p is enabled — as the executor
// identity: Norma starts them with exec.Command("bash"), which takes neither from
// ARTEX, so a symlink named bash to this binary is placed first on PATH. The shim
// (RunAgentEnvShimIfRequested) rebuilds the environment, drops when asked, and execs
// the real bash, which keeps the PID and process group that Norma tracks.
func InstallAgentEnvShim(p ExecPrivilege) error {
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
	if p.Enabled {
		if err := os.Setenv(envExecUID, execIDString(p.UID)); err != nil {
			return err
		}
		if err := os.Setenv(envExecGID, execIDString(p.GID)); err != nil {
			return err
		}
	}
	return os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// RunAgentEnvShimIfRequested makes the process a shim when it was started as one: as
// bash through the PATH shim, as artex __artex-agent-env for an MCP stdio command, as
// artex __artex-exec-drop for one that also drops identity, or as the isolation
// self-test probe (isolation_unix.go). It exits or execs the target; it returns only
// for an ordinary start.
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
	if len(argv) >= 2 && argv[1] == execDropArg {
		runDropShim(argv[2:])
	}
	if len(argv) >= 2 && argv[1] == isolationProbeArg {
		runIsolationProbeMain()
	}
}

// runBashEnvShim rebuilds the environment (and drops to the executor when the shim
// was installed with an identity) and execs the real bash. A shell the agent starts
// from its own shell is not filtered again: ARTEX_EXEC_SEALED says the environment
// was already rebuilt, so what the agent exported crosses there; the identity is
// already the executor's, so the drop passes straight through.
func runBashEnvShim(argv []string) {
	if os.Getenv(envExecUID) != "" {
		// PR_SET_NO_NEW_PRIVS is per thread, so the thread that sets it must be the
		// one that execs. The lock is never released: exec replaces the process.
		runtime.LockOSThread()
		uid, gid, err := execIDsFromEnv()
		if err != nil {
			shimFail(err)
		}
		if err := enterExecutor(uid, gid); err != nil {
			shimFail(err)
		}
		shimExec(os.Getenv(envExecBash), argv)
	}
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
	target, err := resolveCommand(args[1])
	if err != nil {
		shimFail(err)
	}
	if err := sealAgentEnv(); err != nil {
		shimFail(err)
	}
	shimExec(target, args[1:])
}

// runDropShim handles: <uid> <gid> -- <command> <args...>.
func runDropShim(args []string) {
	// Same reason as runBashEnvShim: the no_new_privs flag is per thread.
	runtime.LockOSThread()
	if len(args) < 3 || args[2] != "--" {
		shimFail(fmt.Errorf("drop shim needs <uid> <gid> -- <command> [args]"))
	}
	uid, errU := strconv.Atoi(args[0])
	gid, errG := strconv.Atoi(args[1])
	if errU != nil || errG != nil || len(args) < 4 {
		shimFail(fmt.Errorf("drop shim: malformed identity or command"))
	}
	target, err := resolveCommand(args[3])
	if err != nil {
		shimFail(err)
	}
	if err := enterExecutor(uid, gid); err != nil {
		shimFail(err)
	}
	shimExec(target, args[3:])
}

// resolveCommand resolves a command without a slash through PATH, before the
// environment is rebuilt.
func resolveCommand(command string) (string, error) {
	if strings.Contains(command, "/") {
		return command, nil
	}
	resolved, err := exec.LookPath(command)
	if err != nil {
		return "", fmt.Errorf("command %q: %w", command, err)
	}
	return resolved, nil
}

// shimExec replaces the process with target. It returns only on failure, and then
// the shim stops: a command must never run with the server's identity by mistake.
func shimExec(target string, argv []string) {
	err := syscall.Exec(target, argv, os.Environ())
	shimFail(fmt.Errorf("exec %s: %w", target, err))
}

func shimFail(err error) {
	fmt.Fprintf(os.Stderr, "artex: agent process not started: %v\n", err)
	os.Exit(126)
}

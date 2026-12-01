package server

import (
	"fmt"
	"log"
	"os"
	"strings"
)

// Startup self-test of agent isolation. Before the stores open, the server checks
// that what an agent can run really is isolated from it: IsolationSelfTest
// (isolation_unix.go) starts a probe through the Bash shim, the way the agent's Bash
// starts, and checks from inside it that it runs as the executor, cannot read the
// server's secrets or its process, sees only the allowlisted environment and cannot
// open a database session without the server's password; it also checks that the
// file tools cannot read the secrets. EnforceIsolation then decides the start:
//
//   - The self-test passes: the server starts isolated.
//   - Linux with the privilege drop on (the server is root, as in the Docker image):
//     isolation is expected there and the self-test shows it is broken, so the start
//     stops. ARTEX_ALLOW_UNISOLATED=1 (or the legacy -dev-insecure-no-isolation)
//     explicitly overrides that, and the start goes on degraded.
//   - Anywhere else (not Linux, the server is not root, or -exec-uid=-1): isolation
//     cannot be built on that host, so the server starts degraded with one log line
//     and no flag. The systemd unit (non-root), dev.sh, Windows and macOS start as
//     before.
//
// A degraded start is reported in GET /api/health to a signed-in caller.

// DevNoIsolationFlag is the legacy command-line flag alias of the development escape.
const DevNoIsolationFlag = "dev-insecure-no-isolation"

// AllowUnisolatedEnv is the explicit environment opt-out that lets ARTEX start when
// IsolationSelfTest fails where isolation is required. Must be set to "1".
const AllowUnisolatedEnv = "ARTEX_ALLOW_UNISOLATED"

// AllowUnisolatedFromEnv reports whether ARTEX_ALLOW_UNISOLATED=1 is set.
func AllowUnisolatedFromEnv() bool {
	return strings.TrimSpace(os.Getenv(AllowUnisolatedEnv)) == "1"
}

// The isolation modes the server reports.
const (
	IsolationIsolated = "isolated"
	IsolationDegraded = "degraded"
)

// IsolationStatus is the agent isolation the server runs with.
type IsolationStatus struct {
	Mode string `json:"mode"`
	// Reason is the self-test failure of a degraded start.
	Reason string `json:"reason,omitempty"`
}

// WithIsolationStatus records the result of EnforceIsolation for GET /api/health.
func WithIsolationStatus(st IsolationStatus) Option {
	return func(s *Server) { s.isolation = st }
}

// IsolationTargets are the server's paths and database the self-test checks the
// executor cannot reach.
type IsolationTargets struct {
	DataDir    string
	KeyDir     string
	ConfigPath string
	SkillDir   string
	// DSN is the server's database DSN; only its hosts, ports, user and database
	// name reach the probe, never its password.
	DSN string
}

// EnforceIsolation decides the start from the self-test result. Where the host can
// isolate agents (Linux, root, privilege drop on) a failed self-test stops the start
// unless allowUnisolated is set; elsewhere it degrades with one log line. A passing
// self-test always starts isolated.
func EnforceIsolation(goos string, p ExecPrivilege, selfTest error, allowUnisolated bool) (IsolationStatus, error) {
	if selfTest == nil {
		log.Printf("[isolation] self-test passed: agent processes and file tools run as the executor and cannot reach the server's secrets")
		if allowUnisolated {
			log.Printf("[isolation] %s=1 / -%s is set and not needed: the self-test passed", AllowUnisolatedEnv, DevNoIsolationFlag)
		}
		return IsolationStatus{Mode: IsolationIsolated}, nil
	}
	if allowUnisolated {
		logDegradedBanner(selfTest, isolationRequired(goos, p))
		return IsolationStatus{Mode: IsolationDegraded, Reason: selfTest.Error()}, nil
	}
	if isolationRequired(goos, p) {
		return IsolationStatus{}, fmt.Errorf("agent isolation self-test failed: %v. A server that can isolate agents does not start without isolation: fix the cause above, or set %s=1 (or pass -%s) for development only", selfTest, AllowUnisolatedEnv, DevNoIsolationFlag)
	}
	// The host cannot build the isolation: not Linux, not root, or the drop is off.
	// Keep development usable with a single line; the Docker image isolates.
	log.Printf("[isolation] degraded (development only): %v", selfTest)
	return IsolationStatus{Mode: IsolationDegraded, Reason: selfTest.Error()}, nil
}

// isolationRequired reports whether the host can isolate agents, so that a failed
// self-test means broken isolation: Linux, with the privilege drop on (root).
func isolationRequired(goos string, p ExecPrivilege) bool {
	return goos == "linux" && p.Enabled
}

// degradedBanner is the warning a degraded start logs when ARTEX_ALLOW_UNISOLATED=1
// (or -dev-insecure-no-isolation) explicitly overrides fail-closed startup.
func degradedBanner(cause error, canIsolate bool) []string {
	bar := strings.Repeat("!", 78)
	why := "!! " + AllowUnisolatedEnv + "=1 is set (this host cannot isolate agents without Linux root + -exec-uid). DEVELOPMENT ONLY."
	if canIsolate {
		why = "!! " + AllowUnisolatedEnv + "=1 / -" + DevNoIsolationFlag + " is set. DEVELOPMENT ONLY."
	}
	lines := []string{bar, "!! AGENT ISOLATION IS DEGRADED."}
	lines = append(lines, strings.Split(why, "\n")...)
	return append(lines,
		"!! Self-test failure: "+cause.Error(),
		"!! Agent shells, custom tools, MCP stdio servers and the file tools may read the",
		"!! server's keys (JWT signing key, secret key), its config, its database",
		"!! credentials and its process, and may change skills and tools on disk.",
		"!! Do not use this mode on a server that holds real targets or credentials.",
		bar,
	)
}

func logDegradedBanner(cause error, escaped bool) {
	for _, line := range degradedBanner(cause, escaped) {
		log.Print("[isolation] " + line)
	}
}

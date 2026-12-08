// Package sandbox implements the per-task execution sandbox: the artex-runner
// HTTP protocol, the Docker backend that creates one hardened worker container
// and one egress proxy per task, the deny-by-default egress policy, and the
// panel-side client.
//
// The runner is the only component that talks to the Docker socket; the panel
// keeps the database credentials and the keys, and reaches the runner over an
// internal network with a shared bearer token.
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Environment variables, defaults and limits shared by the panel, the runner
// and the worker images.
const (
	ModeRequired = "required"
	ModeOff      = "off"

	EnvSandboxMode   = "ARTEX_SANDBOX"
	EnvRunnerURL     = "ARTEX_RUNNER_URL"
	EnvRunnerToken   = "ARTEX_RUNNER_TOKEN"
	EnvWorkerImage   = "ARTEX_WORKER_IMAGE"
	EnvProxyImage    = "ARTEX_EGRESS_PROXY_IMAGE"
	EnvWorkspaceRoot = "ARTEX_WORKSPACE_ROOT"
	EnvPanelTasksDir = "ARTEX_PANEL_TASKS_DIR"
	EnvAuditRoot     = "ARTEX_AUDIT_ROOT"
	EnvTaskNetPrefix = "ARTEX_TASK_NET_PREFIX"
	EnvEgressNet     = "ARTEX_EGRESS_NET"

	DefaultRunnerURL      = "http://artex-runner:8789"
	DefaultRunnerAddr     = ":8789"
	DefaultWorkerImage    = "artex-worker:local"
	DefaultProxyImage     = "artex-egress-proxy:local"
	DefaultWorkspaceRoot  = "/app/data/tasks"
	DefaultPanelTasksRoot = "/app/data/tasks"
	DefaultAuditRoot      = "/app/data/egress-audit"
	DefaultTaskNetPrefix  = "artex-task-"
	DefaultEgressNet      = "egress-net"

	DefaultProxyPort = 3128
	DefaultSocksPort = 1080

	DefaultTimeoutMS = 600000
	MaxTimeoutMS     = 3600000
	MaxOutputBytes   = 1 << 20 // 1 MiB per stream
	MaxEnvValueBytes = 8192

	LabelTask      = "artex.task"
	LabelComponent = "artex.component"
	LabelManagedBy = "artex.managed_by"

	ComponentWorker = "worker"
	ComponentProxy  = "egress-proxy"
	ManagedByRunner = "artex-runner"

	WorkerUID = 10001
	WorkerGID = 10001

	// WorkerPycachePrefix is prebuilt by the worker stage of the Dockerfile on
	// the read-only rootfs. Python reads bytecode only from here, never from a
	// __pycache__ shipped in the workspace.
	WorkerPycachePrefix = "/usr/local/lib/artex-pycache"
)

// Typed client and runner errors. A caller can tell a refused request from an
// unavailable runner with errors.Is.
var (
	ErrRunnerUnavailable = errors.New("sandbox runner unavailable")
	ErrUnauthorized      = errors.New("sandbox runner unauthorized")
	ErrBadRequest        = errors.New("sandbox runner invalid request")
	ErrNotFound          = errors.New("sandbox task not found")
	ErrDockerUnavailable = errors.New("sandbox runner cannot reach docker")
	// ErrMissingSandboxContext means the caller ran a sandbox command without
	// the per-task run metadata. It is a caller/run-state error, never a runner
	// outage.
	ErrMissingSandboxContext = errors.New("missing task sandbox context")
)

// ExecRequest is the request body for POST /v1/tasks/{id}/exec.
type ExecRequest struct {
	Argv         []string          `json:"argv"`
	Workdir      string            `json:"workdir,omitempty"`
	TimeoutMS    int               `json:"timeout_ms,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	ScopeDomains []string          `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string          `json:"scope_cidrs,omitempty"`
}

// ExecResponse is the response body for POST /v1/tasks/{id}/exec.
type ExecResponse struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
}

// KillResponse is the response body for POST /v1/tasks/{id}/kill.
type KillResponse struct {
	Killed bool `json:"killed"`
}

// DeleteResponse is the response body for DELETE /v1/tasks/{id}.
type DeleteResponse struct {
	Deleted bool `json:"deleted"`
}

// HealthResponse is the response body for GET /v1/health.
type HealthResponse struct {
	OK      bool   `json:"ok"`
	Docker  bool   `json:"docker"`
	Workers int    `json:"workers"`
	Version string `json:"version"`
}

// PanelConfig holds the panel-side sandbox configuration parsed from the
// environment.
type PanelConfig struct {
	Mode        string
	RunnerURL   string
	RunnerToken string
}

// ModeFromEnv reads ARTEX_SANDBOX. Unset or empty means required: the sandbox
// is the default, and "off" is the explicit degraded mode.
func ModeFromEnv() (string, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(EnvSandboxMode)))
	switch raw {
	case "", ModeRequired:
		return ModeRequired, nil
	case ModeOff:
		return ModeOff, nil
	default:
		return "", fmt.Errorf("invalid %s=%q (want %q or %q)", EnvSandboxMode, raw, ModeRequired, ModeOff)
	}
}

// PanelConfigFromEnv parses ARTEX_SANDBOX, ARTEX_RUNNER_URL and
// ARTEX_RUNNER_TOKEN.
func PanelConfigFromEnv() (PanelConfig, error) {
	mode, err := ModeFromEnv()
	if err != nil {
		return PanelConfig{}, err
	}
	u := strings.TrimSpace(os.Getenv(EnvRunnerURL))
	if u == "" {
		u = DefaultRunnerURL
	}
	return PanelConfig{
		Mode:        mode,
		RunnerURL:   strings.TrimRight(u, "/"),
		RunnerToken: strings.TrimSpace(os.Getenv(EnvRunnerToken)),
	}, nil
}

// IsUnavailable reports whether err means the runner or Docker cannot be
// reached (as opposed to a refused or invalid request).
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrRunnerUnavailable) || errors.Is(err, ErrDockerUnavailable)
}

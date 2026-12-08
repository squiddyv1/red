package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxRunner is the minimal execution interface the agent package needs from
// the runner client (*sandbox.Client in production, a fake in tests).
type SandboxRunner interface {
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
}

// SandboxExecutor wires the panel's sandbox mode and runner client into the
// agent tools. It is process-wide because the SDK starts Bash itself, outside
// any per-server struct.
type SandboxExecutor struct {
	Mode   string
	Runner SandboxRunner
	// OnUnavailable is called when the runner cannot be reached for a task, so
	// the engine can pause the task. There is no local fallback in required mode.
	OnUnavailable func(taskID string, err error)
}

var activeSandboxExecutor atomic.Pointer[SandboxExecutor]

// SetSandboxExecutor installs (or clears when nil) the process-wide sandbox
// executor.
func SetSandboxExecutor(ex *SandboxExecutor) { activeSandboxExecutor.Store(ex) }

// CurrentSandboxExecutor returns the installed sandbox executor, if any.
func CurrentSandboxExecutor() *SandboxExecutor { return activeSandboxExecutor.Load() }

// SandboxRequired reports whether the process-wide executor is in required
// mode. Every local-execution path checks it before running anything itself.
func SandboxRequired() bool {
	ex := activeSandboxExecutor.Load()
	return ex != nil && ex.Mode == sandbox.ModeRequired
}

// SandboxRunInfo carries the per-task sandbox metadata on context.Context: the
// task id, its panel workspace path, and the operator-approved egress scope.
type SandboxRunInfo struct {
	TaskID       string
	TaskDir      string // panel path of the task workspace (data/tasks/<id>)
	ScopeDomains []string
	ScopeCIDRs   []string
	// Scope, when set, returns the CURRENT egress scope and overrides the static
	// fields above. It lets a run re-read the DB at the moment of use, so an
	// operator approval or revocation reaches an already-running worker on its
	// next command/WebFetch instead of only the next run. nil keeps the static
	// snapshot (tests and callers with no DB).
	Scope func() (domains, cidrs []string)
}

// CurrentScope returns the run's live egress scope when Scope is set, otherwise
// the static snapshot. A failed live read must yield an empty/partial scope, and
// callers still treat an empty scope as deny-all (never widen).
func (i SandboxRunInfo) CurrentScope() (domains, cidrs []string) {
	if i.Scope != nil {
		return i.Scope()
	}
	return i.ScopeDomains, i.ScopeCIDRs
}

type sandboxCtxKey struct{}

// WithSandboxRunInfo attaches per-task sandbox metadata to ctx.
func WithSandboxRunInfo(ctx context.Context, info SandboxRunInfo) context.Context {
	return context.WithValue(ctx, sandboxCtxKey{}, info)
}

// SandboxRunInfoFromContext retrieves per-task sandbox metadata from ctx.
func SandboxRunInfoFromContext(ctx context.Context) (SandboxRunInfo, bool) {
	if ctx == nil {
		return SandboxRunInfo{}, false
	}
	v, ok := ctx.Value(sandboxCtxKey{}).(SandboxRunInfo)
	return v, ok && v.TaskID != ""
}

// sandboxPolicyResolver, when set, resolves names for the egress policies the
// panel builds; tests use it so a name can answer differently between lookups.
var sandboxPolicyResolver func(ctx context.Context, host string) ([]netip.Addr, error)

// SetSandboxPolicyResolver installs the test resolver of the egress policies,
// or clears it with nil.
func SetSandboxPolicyResolver(f func(ctx context.Context, host string) ([]netip.Addr, error)) {
	sandboxPolicyResolver = f
}

// EgressPolicyForRun builds the task's sandbox egress policy from ctx, or nil
// when the run carries no sandbox metadata.
func EgressPolicyForRun(ctx context.Context) *sandbox.EgressPolicy {
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok {
		return nil
	}
	domains, cidrs := info.CurrentScope()
	pol, err := sandbox.NewEgressPolicy(info.TaskID, domains, cidrs, nil)
	if err != nil {
		// A malformed scope must deny everything rather than widen: an empty
		// policy allows no destination at all.
		pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, nil)
	}
	if sandboxPolicyResolver != nil {
		pol.Resolver = sandboxPolicyResolver
	}
	return pol
}

// containerWorkdir maps a panel working directory under TaskDir onto the same
// panel path inside the worker. The worker bind-mounts the task directory at
// both /workspace and its panel path, so keeping the panel path makes relative
// paths, `pwd` and absolute paths the agent was told agree with the panel's file
// tools. Anything outside the task workspace falls back to /workspace.
func containerWorkdir(taskDir, workingDir string) string {
	if strings.TrimSpace(workingDir) == "" || strings.TrimSpace(taskDir) == "" {
		return "/workspace"
	}
	cleanTask := filepath.Clean(taskDir)
	rel, err := filepath.Rel(cleanTask, filepath.Clean(workingDir))
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "/workspace"
	}
	if rel == "." {
		return path.Clean(filepath.ToSlash(cleanTask))
	}
	return path.Clean(filepath.ToSlash(cleanTask) + "/" + filepath.ToSlash(rel))
}

// ExecInSandbox runs argv inside the task's worker container through the
// configured runner. In required mode it fails closed (no local fallback) and
// notifies OnUnavailable when the runner cannot be reached so the engine
// pauses the task.
func ExecInSandbox(ctx context.Context, argv []string, workingDir string, timeoutMS int, env []string) (sandbox.ExecResponse, error) {
	if err := ctx.Err(); err != nil {
		return sandbox.ExecResponse{}, err
	}
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return sandbox.ExecResponse{}, errors.New("sandbox executor not in required mode")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return sandbox.ExecResponse{}, fmt.Errorf("%w (no local fallback)", sandbox.ErrMissingSandboxContext)
	}
	if ex.Runner == nil {
		err := fmt.Errorf("%w: runner client is not configured", sandbox.ErrRunnerUnavailable)
		if ex.OnUnavailable != nil {
			ex.OnUnavailable(info.TaskID, err)
		}
		return sandbox.ExecResponse{}, err
	}
	domains, cidrs := info.CurrentScope()
	req := sandbox.ExecRequest{
		Argv:         argv,
		Workdir:      containerWorkdir(info.TaskDir, workingDir),
		TimeoutMS:    timeoutMS,
		Env:          sandbox.FilterPanelEnv(env),
		ScopeDomains: domains,
		ScopeCIDRs:   cidrs,
	}
	resp, err := ex.Runner.Exec(ctx, info.TaskID, req)
	RecordScopeDenials(ctx, resp.Stdout+"\n"+resp.Stderr)
	// A run deadline or task cancellation says nothing about runner health.
	if err != nil && ctx.Err() == nil && sandbox.IsUnavailable(err) && ex.OnUnavailable != nil {
		ex.OnUnavailable(info.TaskID, err)
	}
	return resp, err
}

// sandboxBashTool wraps the SDK Bash tool so every Bash call routes through
// artex-runner when ARTEX_SANDBOX=required. The SDK starts its own shell, so
// this wrapper is the only place the panel can intercept it.
type sandboxBashTool struct {
	actool.CoreTool
}

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !SandboxRequired() {
		return t.CoreTool.Call(ctx, input, tc)
	}
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid Bash arguments: %v", err)), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	resp, err := ExecInSandbox(ctx, []string{"bash", "-c", in.Command}, workDir, in.TimeoutMS, env)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err)), nil
	}
	return formatSandboxExecResult(resp, tc), nil
}

func formatSandboxExecResult(resp sandbox.ExecResponse, tc *actool.ToolContext) actool.Result {
	var b strings.Builder
	if resp.Stdout != "" {
		b.WriteString(resp.Stdout)
	}
	if resp.Stderr != "" {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(resp.Stderr)
	}
	if resp.Truncated {
		b.WriteString("\n[output truncated at 1 MiB]")
	}
	out := b.String()
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if resp.TimedOut {
		return actool.Errorf(fmt.Sprintf("%s\n\n[command timed out (exit code %d)]", out, resp.ExitCode))
	}
	if resp.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, resp.ExitCode))
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out)
}

// sandboxRedirectCheck refuses a WebFetch redirect hop the task's egress policy
// does not allow. Through a proxy the sandbox dialer only sees the proxy, so
// this is where each hop is checked; the policy is re-read per hop so an
// approval or revocation reaches a running run. A nil policy refuses every hop.
// The target gate (check) decides first: CheckURL resolves the name, and a hop
// the gate has not approved must not reach DNS.
func sandboxRedirectCheck(policy func() *sandbox.EgressPolicy, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		pol := policy()
		if pol == nil {
			return errors.New("sandbox WebFetch blocked redirect: missing task egress policy")
		}
		if err := check(req, via); err != nil {
			return err
		}
		if err := pol.CheckURL(req.Context(), req.URL.String()); err != nil {
			return fmt.Errorf("sandbox WebFetch blocked redirect: %w", err)
		}
		return nil
	}
}

// sandboxScopeDialContext wraps baseDial so every TCP connection made by panel
// WebFetch in required mode validates and pins the target address through the
// task's egress policy: non-scope IPs, IMDS, loopback, RFC1918 and IPv6 are
// refused on every hop and redirect. policy is re-evaluated per dial so an
// operator approval/revocation applies to an already-running run, not only to
// new ones.
func sandboxScopeDialContext(policy func() *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SandboxScopeDialContext("WebFetch", policy, baseDial)
}

// SandboxScopeDialContext is the sandbox dialer of a panel tool that connects
// out from the panel process itself: it validates and pins the target address
// through the task's egress policy on every connection. label names the tool in
// a refusal. policy is read per dial, so an operator approval or revocation
// applies to an already-running run.
func SandboxScopeDialContext(label string, policy func() *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		pol := policy()
		if pol == nil {
			// Required mode with no policy must deny, never fall through to an
			// unscoped dial.
			return nil, fmt.Errorf("sandbox %s blocked: no egress policy for this run", label)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked invalid target %q: %w", label, addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox %s blocked invalid port %q", label, portStr)
		}
		pinnedIP, err := pol.ResolveAndCheck(ctx, host)
		if err != nil {
			// Record the scope denial on the run so ask_operator can tell the
			// operator which target needs approving (and skip pausing once it is).
			RecordScopeDenials(ctx, err.Error())
			return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
		}
		pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
		if baseDial != nil {
			return baseDial(ctx, network, pinnedAddr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, pinnedAddr)
	}
}

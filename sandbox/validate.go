package sandbox

import (
	"fmt"
	"log"
	"net/netip"
	"path"
	"regexp"
	"strings"
)

var (
	taskIDRE  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	// A scope domain: labels of letters, digits, '-' or '_', optionally "*." first.
	scopeDomainRE = regexp.MustCompile(`^(\*\.)?[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*\.?$`)
)

// MaxScopeEntries caps scope_domains and scope_cidrs (each) in one request.
const MaxScopeEntries = 1024

// ValidateTaskID verifies a task id is safe for Docker names, labels and
// workspace paths.
func ValidateTaskID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" || !taskIDRE.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("%w: invalid task id %q", ErrBadRequest, id)
	}
	return nil
}

// IsForbiddenEnvName reports whether name matches a forbidden secret, cloud or
// database pattern: ARTEX_*, *_KEY, *_TOKEN, *_PASSWORD, *_SECRET, PG*, AWS_*,
// GCP_*, AZURE_*. A worker never needs any of them.
func IsForbiddenEnvName(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	if u == "" {
		return true
	}
	for _, prefix := range []string{"ARTEX_", "PG", "AWS_", "GCP_", "AZURE_"} {
		if strings.HasPrefix(u, prefix) {
			return true
		}
	}
	for _, suffix := range []string{"_KEY", "_TOKEN", "_PASSWORD", "_SECRET"} {
		if strings.HasSuffix(u, suffix) {
			return true
		}
	}
	return false
}

// isReservedEnvName reports whether name is set by the worker itself (proxy
// routing, PATH, where Python reads bytecode) or makes a shell, the loader or
// an interpreter run code the command did not ask for (LD_*, BASH_ENV, ENV,
// GCONV_PATH, PYTHONPATH, ...). A request may not set these in either backend.
func isReservedEnvName(name string) bool {
	u := strings.ToUpper(name)
	switch u {
	case "PATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE",
		"BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "IFS", "PROMPT_COMMAND",
		"GCONV_PATH", "GLIBC_TUNABLES", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
		"NODE_OPTIONS", "PERL5OPT", "PERL5LIB", "RUBYOPT", "JAVA_TOOL_OPTIONS",
		"GIT_SSH_COMMAND", "GIT_CONFIG_PARAMETERS":
		return true
	}
	return strings.HasPrefix(u, "LD_")
}

// ValidateEnv rejects forbidden or reserved variable names, invalid names, NUL
// bytes and values over 8192 bytes. It is always an error, never a silent drop.
func ValidateEnv(env map[string]string) error {
	for k, v := range env {
		if !envNameRE.MatchString(k) {
			return fmt.Errorf("%w: invalid env variable name %q", ErrBadRequest, k)
		}
		if IsForbiddenEnvName(k) || isReservedEnvName(k) {
			return fmt.Errorf("%w: forbidden env variable %q", ErrBadRequest, k)
		}
		if len(v) > MaxEnvValueBytes {
			return fmt.Errorf("%w: env variable %q exceeds %d bytes", ErrBadRequest, k, MaxEnvValueBytes)
		}
		if strings.ContainsRune(v, 0) {
			return fmt.Errorf("%w: env variable %q contains NUL byte", ErrBadRequest, k)
		}
	}
	return nil
}

// FilterPanelEnv strips forbidden and reserved variables from the panel's
// per-call env slice before they reach the runner (which validates strictly as
// well). Worker proxy and home variables set by the runner are never overridden
// from the panel process.
func FilterPanelEnv(kvs []string) map[string]string {
	out := make(map[string]string)
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !envNameRE.MatchString(k) || IsForbiddenEnvName(k) || isReservedEnvName(k) || len(v) > MaxEnvValueBytes || strings.ContainsRune(v, 0) {
			continue
		}
		switch strings.ToUpper(k) {
		case "HOME", "XDG_CACHE_HOME":
			continue
		}
		out[k] = v
	}
	return out
}

// ValidatePanelTasksRoot verifies the panel-visible tasks root that the worker
// mirrors as a second bind mount. It must be an absolute, clean path that is not
// the filesystem root and not a system directory the kernel or Docker needs, so
// a per-task bind can never land on /etc, /usr or /proc.
func ValidatePanelTasksRoot(root string) error {
	if root == "" || !path.IsAbs(root) {
		return fmt.Errorf("panel tasks root %q must be an absolute path", root)
	}
	if clean := path.Clean(root); clean != root {
		return fmt.Errorf("panel tasks root %q must be clean (got %q)", root, clean)
	}
	if root == "/" {
		return fmt.Errorf("panel tasks root must not be /")
	}
	for _, forbidden := range []string{"/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib"} {
		if root == forbidden || strings.HasPrefix(root, forbidden+"/") {
			return fmt.Errorf("panel tasks root %q must not be under %s", root, forbidden)
		}
	}
	return nil
}

// ValidateExecRequest validates and normalizes an ExecRequest in place: argv
// must be non-empty and NUL-free, the timeout inside the allowed range, the
// workdir inside /workspace or the requesting task's panel directory, and the
// env allowed.
func ValidateExecRequest(req *ExecRequest, taskID, panelTasksRoot string) error {
	if req == nil {
		return fmt.Errorf("%w: missing request body", ErrBadRequest)
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return fmt.Errorf("%w: argv must be non-empty", ErrBadRequest)
	}
	for i, arg := range req.Argv {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%w: argv[%d] contains NUL byte", ErrBadRequest, i)
		}
	}
	if req.TimeoutMS < 0 || req.TimeoutMS > MaxTimeoutMS {
		return fmt.Errorf("%w: timeout_ms must be between 0 and %d", ErrBadRequest, MaxTimeoutMS)
	}
	if req.TimeoutMS == 0 {
		req.TimeoutMS = DefaultTimeoutMS
	}
	if strings.TrimSpace(req.Workdir) == "" {
		req.Workdir = "/workspace"
	} else {
		clean := path.Clean(req.Workdir)
		if err := validateExecWorkdir(clean, taskID, panelTasksRoot); err != nil {
			return err
		}
		req.Workdir = clean
	}
	if len(req.ScopeDomains) > MaxScopeEntries || len(req.ScopeCIDRs) > MaxScopeEntries {
		return fmt.Errorf("%w: more than %d scope entries", ErrBadRequest, MaxScopeEntries)
	}
	var dropped int
	req.ScopeDomains, dropped = filterScope(req.ScopeDomains, validScopeDomain)
	n := dropped
	req.ScopeCIDRs, dropped = filterScope(req.ScopeCIDRs, validScopeCIDR)
	if n += dropped; n > 0 {
		log.Printf("[runner] exec request: dropped %d invalid scope entries", n)
	}
	return ValidateEnv(req.Env)
}

// filterScope keeps the entries ok accepts. Both backends join scope entries
// with commas into the egress proxy's environment, so an entry holding a comma
// would add entries nobody approved; it is dropped whole, never split. The
// panel builds scope from free-text fields, so one odd entry must not fail
// every command: a narrower scope fails closed at the deny-by-default proxy.
func filterScope(entries []string, ok func(string) bool) ([]string, int) {
	out := entries[:0:0]
	for _, e := range entries {
		if ok(e) {
			out = append(out, e)
		}
	}
	return out, len(entries) - len(out)
}

func validScopeDomain(d string) bool { return len(d) <= 253 && scopeDomainRE.MatchString(d) }

func validScopeCIDR(c string) bool {
	if _, err := netip.ParsePrefix(c); err == nil {
		return true
	}
	_, err := netip.ParseAddr(c)
	return err == nil
}

// validateExecWorkdir accepts the worker's /workspace tree and the panel path
// of this task only: the worker bind-mounts the task directory at both. Another
// task's panel directory, or the tasks root itself, stays a bad request.
func validateExecWorkdir(workdir, taskID, panelTasksRoot string) error {
	if workdir == "/workspace" || strings.HasPrefix(workdir, "/workspace/") {
		return nil
	}
	if ValidatePanelTasksRoot(panelTasksRoot) == nil && ValidateTaskID(taskID) == nil {
		taskDir := path.Join(panelTasksRoot, taskID)
		if workdir == taskDir || strings.HasPrefix(workdir, taskDir+"/") {
			return nil
		}
	}
	return fmt.Errorf("%w: workdir must stay inside /workspace or the task's panel directory (got %q)", ErrBadRequest, workdir)
}

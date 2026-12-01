package sandbox

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

var (
	taskIDRE  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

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

// ValidateEnv rejects forbidden names, invalid names, NUL bytes and values
// over 8192 bytes. It is always an error, never a silent drop.
func ValidateEnv(env map[string]string) error {
	for k, v := range env {
		if !envNameRE.MatchString(k) {
			return fmt.Errorf("%w: invalid env variable name %q", ErrBadRequest, k)
		}
		if IsForbiddenEnvName(k) {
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

// FilterPanelEnv strips forbidden variables from the panel's per-call env
// slice before they reach the runner (which validates strictly as well). Worker
// proxy and home variables set by the runner are never overridden from the
// panel process.
func FilterPanelEnv(kvs []string) map[string]string {
	out := make(map[string]string)
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !envNameRE.MatchString(k) || IsForbiddenEnvName(k) || len(v) > MaxEnvValueBytes || strings.ContainsRune(v, 0) {
			continue
		}
		switch strings.ToUpper(k) {
		case "PATH", "HOME", "XDG_CACHE_HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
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
	return ValidateEnv(req.Env)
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

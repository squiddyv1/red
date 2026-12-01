package server

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// SandboxClient is the subset of *sandbox.Client the panel and the engine use.
type SandboxClient interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error)
	Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error)
}

// WithSandbox configures the panel's execution mode ("required" or "off") and
// its artex-runner client.
func WithSandbox(client SandboxClient, mode string) Option {
	return func(s *Server) {
		s.sandboxClient = client
		s.sandboxMode = mode
	}
}

// LogSandboxOffBanner logs one prominent startup warning when
// ARTEX_SANDBOX=off is explicitly selected. The mode is a deliberate degraded
// state, not an accident: agent commands then run in the panel container.
func LogSandboxOffBanner() {
	bar := strings.Repeat("!", 78)
	log.Print("[sandbox] " + bar)
	log.Print("[sandbox] !! WARNING: SANDBOX IS OFF (ARTEX_SANDBOX=off) — EXPLICIT DEGRADED MODE.")
	log.Print("[sandbox] !! Agent commands will execute locally on the panel container instead of")
	log.Print("[sandbox] !! isolated per-task artex-worker containers. Do not use with untrusted targets.")
	log.Print("[sandbox] " + bar)
}

// checkSandboxReady verifies artex-runner is reachable and connected to Docker
// before a task is created or started in required mode.
func (s *Server) checkSandboxReady(ctx context.Context) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("%w: ARTEX_SANDBOX=required but no runner client is configured (set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN)", sandbox.ErrRunnerUnavailable)
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(hctx)
	if err != nil {
		return fmt.Errorf("cannot start task: sandbox runner unavailable (%w)", err)
	}
	if !h.OK || !h.Docker {
		return fmt.Errorf("cannot start task: %w (health ok=%v docker=%v)", sandbox.ErrDockerUnavailable, h.OK, h.Docker)
	}
	return nil
}

// taskSandboxRunInfo builds the per-task sandbox metadata for an exec through
// the runner: the workspace path and the egress allowlist derived from the
// task's operator-approved scope.
//
// Egress is deny-by-default. Only task_scope rows with approved_by_operator=true
// count; agent-written and auto-inserted rows are coverage-only and never widen
// the sandbox. An approved company scope expands to that company's scope and
// attributed assets (upstream 643e814a; 12d materializes this at approval time).
func taskSandboxRunInfo(pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
	info := agent.SandboxRunInfo{
		TaskID:  taskID,
		TaskDir: filepath.Join(dataDir, "tasks", taskID),
	}
	if pg == nil {
		return info
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return info
	}
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d != "" && !seenDom[d] {
			seenDom[d] = true
			info.ScopeDomains = append(info.ScopeDomains, d)
		}
	}
	addCIDR := func(c string) {
		c = strings.TrimSpace(c)
		if c != "" && !seenCIDR[c] {
			seenCIDR[c] = true
			info.ScopeCIDRs = append(info.ScopeCIDRs, c)
		}
	}
	var companyIDs []int64
	seenComp := map[int64]bool{}
	if rows, err := pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true`, tid); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, dom, netStr, val string
			var compID int64
			if rows.Scan(&kind, &dom, &netStr, &val, &compID) == nil {
				switch kind {
				case "company":
					if compID > 0 && !seenComp[compID] {
						seenComp[compID] = true
						companyIDs = append(companyIDs, compID)
					}
				case "domain", "root_domain", "subdomain":
					if dom != "" {
						addDom(dom)
					} else {
						addDom(val)
					}
				case "cidr", "ip", "ip_range":
					if netStr != "" {
						addCIDR(netStr)
					} else {
						addCIDR(val)
					}
				}
			}
		}
	}
	// Company-scoped tasks reach their targets: expand each approved company
	// reference into its registered scope and attributed assets.
	for _, cid := range companyIDs {
		if rows, err := pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,'') FROM company_scope WHERE company_id=$1`, cid); err == nil {
			for rows.Next() {
				var kind, dom, netStr string
				if rows.Scan(&kind, &dom, &netStr) == nil {
					switch kind {
					case "domain":
						addDom(dom)
					case "ip", "cidr":
						addCIDR(netStr)
					}
				}
			}
			rows.Close()
		}
		if rows, err := pg.Query(`SELECT COALESCE(root_domain,''), COALESCE(domain,''), COALESCE(ip,'') FROM assets WHERE company_id=$1`, cid); err == nil {
			for rows.Next() {
				var rdom, dom, ip string
				if rows.Scan(&rdom, &dom, &ip) == nil {
					if rdom != "" {
						addDom(rdom)
					}
					if dom != "" {
						addDom(dom)
					}
					if ip != "" {
						addCIDR(ip)
					}
				}
			}
			rows.Close()
		}
	}
	// An operator "allow" intercept rule for a domain or network is an explicit
	// decision for this task; it grants egress like an approved scope row.
	if rows, err := pg.Query(`SELECT kind, pattern FROM task_intercept_rules WHERE task_id=$1 AND enabled=true AND action='allow'`, tid); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, pat string
			if rows.Scan(&kind, &pat) == nil {
				switch kind {
				case "exact_domain", "fuzzy_domain":
					addDom(pat)
				case "cidr", "exact_ip", "fuzzy_ip":
					addCIDR(pat)
				}
			}
		}
	}
	return info
}

package mcphttp

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/Autumn-27/artex/internal/netguard"
)

// Remote MCP endpoints are configured by the operator. This guard is not a
// privilege boundary: it is the same defence-in-depth default the notification
// channels use, so a configured URL cannot silently reach loopback, link-local
// or the cloud metadata endpoint. A local MCP server is a legitimate setup,
// hence the explicit opt-out rather than a hardcoded allowance. The opt-out
// covers loopback only: metadata and link-local addresses stay refused.
const AllowLocalTargetsEnv = netguard.MCPAllowLocalEnv

func allowLocalTargets() bool {
	return netguard.EnvTrue(AllowLocalTargetsEnv)
}

// isBlockedDialIP mirrors the shared classifier's delivery default: RFC1918
// ranges are intentionally allowed (LAN MCP servers are normal), while loopback,
// link-local (including metadata), unspecified and multicast are refused.
func isBlockedDialIP(ip net.IP) bool {
	return netguard.IsSensitiveIP(ip)
}

// dialAllowed applies the guard to one dialled IP. ARTEX_MCP_ALLOW_LOCAL lets a
// local MCP server through: it exempts loopback and nothing else.
func dialAllowed(addr netip.Addr, allowLocal bool) bool {
	if !netguard.IsSensitive(addr) {
		return true
	}
	return allowLocal && netguard.Normalize(addr).IsLoopback()
}

var mcpDialControl = netguard.DialControl(
	func(addr netip.Addr) bool { return !dialAllowed(addr, allowLocalTargets()) },
	func(addr netip.Addr) error {
		return fmt.Errorf("mcp: refusing to dial loopback/link-local address %s (set %s=1 for a local MCP server)", addr, AllowLocalTargetsEnv)
	},
)

// mcpTransport is shared by the Streamable HTTP and legacy SSE clients. The
// proxy is cleared deliberately: with a proxy the dial hook would see the
// proxy's address, not the MCP endpoint, and could not enforce the guard.
func mcpTransport(insecure bool) *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t = &http.Transport{}
	} else {
		t = t.Clone()
	}
	t.Proxy = nil
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: mcpDialControl}).DialContext
	if insecure {
		tc := &tls.Config{}
		if t.TLSClientConfig != nil {
			tc = t.TLSClientConfig.Clone()
		}
		tc.InsecureSkipVerify = true //nolint:gosec // explicit opt-out for self-signed MCP servers
		t.TLSClientConfig = tc
	}
	return t
}

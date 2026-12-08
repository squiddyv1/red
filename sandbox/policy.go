package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Metadata and reserved private ranges denied by default unless explicitly
// listed in the task's approved scope CIDRs.
var defaultDeniedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"100.100.100.200/32", // Alibaba Cloud metadata
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure wireserver / metadata
	"169.254.0.0/16",   // AWS/GCP/Azure link-local & 169.254.169.254 metadata
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"fd00:ec2::254/128", // AWS IPv6 IMDS
	"ff00::/8",
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EgressLogEntry is one JSON line logged per connection decision.
type EgressLogEntry struct {
	TaskID     string `json:"task_id"`
	TS         string `json:"ts"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ResolvedIP string `json:"resolved_ip"`
	Protocol   string `json:"protocol"`
	Decision   string `json:"decision"`
	Bytes      int64  `json:"bytes"`
}

// EgressLogger writes JSONL connection records to stdout and optionally to a
// per-task file on a proxy-only mount. The worker never gets the mount, so the
// agent cannot tamper with the audit trail.
type EgressLogger struct {
	mu     sync.Mutex
	stdout io.Writer
	file   *os.File
	taskID string
}

// NewEgressLogger creates a logger writing to stdout (or w) and optionally
// logPath.
func NewEgressLogger(taskID, logPath string, stdout io.Writer) *EgressLogger {
	if stdout == nil {
		stdout = os.Stdout
	}
	l := &EgressLogger{taskID: taskID, stdout: stdout}
	if strings.TrimSpace(logPath) != "" {
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			l.file = f
		}
	}
	return l
}

// Close closes the underlying log file if open.
func (l *EgressLogger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

// Log emits one JSONL line to both stdout and the per-task egress.jsonl file.
func (l *EgressLogger) Log(e EgressLogEntry) {
	if l == nil {
		return
	}
	if e.TaskID == "" {
		e.TaskID = l.taskID
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stdout != nil {
		_, _ = l.stdout.Write(raw)
	}
	if l.file != nil {
		_, _ = l.file.Write(raw)
	}
}

// egressScopeHint keeps sandbox egress denials non-silent about how egress is
// granted: a target-gate approval clears the tool gate only and never widens
// worker egress.
const egressScopeHint = " (approve target in Task Scope; target-gate approval only clears the tool gate and does not widen worker egress)"

// The denial texts are also parsed back (ScopeDeniedHosts) so a worker run can
// record which target it is waiting for an approval on. Keep the patterns next
// to the messages they match so the two cannot drift.
const (
	scopeDeniedDomainMsg = `egress denied: domain %q is not in task scope`
	scopeDeniedIPMsg     = `egress denied: IP %s is not in task scope CIDRs`
)

var (
	scopeDeniedDomainRe = regexp.MustCompile(`egress denied: domain "([^"]+)" is not in task scope`)
	scopeDeniedIPRe     = regexp.MustCompile(`egress denied: IP (\S+) is not in task scope CIDRs`)
)

// ScopeDeniedHosts extracts the hosts named by egress-scope denials in text (an
// exec result or a WebFetch dial error). It returns nil when the text carries no
// such denial.
func ScopeDeniedHosts(text string) []string {
	var out []string
	for _, m := range scopeDeniedDomainRe.FindAllStringSubmatch(text, -1) {
		if m[1] != "" {
			out = append(out, m[1])
		}
	}
	for _, m := range scopeDeniedIPRe.FindAllStringSubmatch(text, -1) {
		if m[1] != "" {
			out = append(out, m[1])
		}
	}
	return out
}

// EgressPolicy enforces a per-task domain/CIDR allowlist with DNS pinning.
// Egress is deny-by-default: an empty policy allows nothing.
type EgressPolicy struct {
	TaskID  string
	Domains []string
	CIDRs   []netip.Prefix
	// Never lists prefixes no scope may open (the backend's networks, the
	// Docker host's bridge gateways, metadata and loopback).
	Never    []netip.Prefix
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Dialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger   *EgressLogger
}

// NewEgressPolicy parses domain suffixes and IP/CIDR entries.
func NewEgressPolicy(taskID string, domains, cidrs []string, logger *EgressLogger) (*EgressPolicy, error) {
	p := &EgressPolicy{
		TaskID: taskID,
		Logger: logger,
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d != "" {
			p.Domains = append(p.Domains, d)
		}
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope CIDR %q: %w", raw, err)
			}
			p.CIDRs = append(p.CIDRs, pfx.Masked())
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope IP %q: %w", raw, err)
			}
			addr = addr.Unmap()
			p.CIDRs = append(p.CIDRs, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return p, nil
}

// ParseCSV splits a comma-separated environment value into trimmed non-empty
// items.
func ParseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func (p *EgressPolicy) domainAllowed(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, suffix := range p.Domains {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

// nat64WKP is the NAT64 well-known prefix (RFC 6052): a NAT64 gateway connects
// 64:ff9b::a.b.c.d to the IPv4 address a.b.c.d.
var nat64WKP = netip.MustParsePrefix("64:ff9b::/96")

func (p *EgressPolicy) inNever(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, pfx := range p.Never {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// AllowsDomain reports whether host matches the scope domains, the check
// ResolveAndCheck makes on a name before it resolves it. It resolves nothing.
func (p *EgressPolicy) AllowsDomain(host string) bool { return p.domainAllowed(host) }

func (p *EgressPolicy) ipInScopeCIDR(addr netip.Addr) bool {
	addr = addr.Unmap()
	if p.inNever(addr) {
		return false
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		if v4 := netip.AddrFrom4([4]byte(b[12:])); p.inNever(v4) || isDefaultDeniedAddr(v4) {
			return false
		}
	}
	for _, pfx := range p.CIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// Permits reports whether host is already inside the policy's approved scope: a
// literal IP must match an approved CIDR, a domain must match an approved
// suffix. It deliberately does not resolve DNS. A nil policy permits nothing.
func (p *EgressPolicy) Permits(host string) bool {
	if p == nil {
		return false
	}
	h := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if h == "" {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return p.ipInScopeCIDR(addr)
	}
	return p.domainAllowed(h)
}

// isDefaultDeniedAddr reports whether addr is private, loopback, link-local,
// metadata or IPv6. Every IPv6 address is denied unless it is explicitly in the
// approved CIDRs.
func isDefaultDeniedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.Is6() {
		return true
	}
	for _, pfx := range defaultDeniedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (p *EgressPolicy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.Resolver != nil {
		return p.Resolver(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// ResolveAndCheck validates host against the allowlist, resolves DNS once if
// host is a domain name, checks every resolved IP against the default-deny,
// private, metadata and IPv6 rules, and returns the pinned address to dial
// directly (zero rebinding window).
func (p *EgressPolicy) ResolveAndCheck(ctx context.Context, host string) (netip.Addr, error) {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return netip.Addr{}, errors.New("egress denied: empty host")
	}

	// A literal IP is allowed only if it is explicitly in the approved CIDRs.
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if !p.ipInScopeCIDR(addr) {
			return addr, fmt.Errorf(scopeDeniedIPMsg+egressScopeHint, addr)
		}
		return addr, nil
	}

	// A domain must match an approved suffix.
	if !p.domainAllowed(h) {
		return netip.Addr{}, fmt.Errorf(scopeDeniedDomainMsg+egressScopeHint, h)
	}

	addrs, err := p.resolve(ctx, h)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("egress denied: dns lookup failed for %q: %v", h, err)
	}
	for _, addr := range addrs {
		addr = addr.Unmap()
		if p.ipInScopeCIDR(addr) {
			return addr, nil
		}
		if isDefaultDeniedAddr(addr) || p.inNever(addr) {
			continue
		}
		return addr, nil
	}
	return addrs[0].Unmap(), fmt.Errorf("egress denied: %q resolved only to disallowed/private/IPv6 address %s", h, addrs[0].Unmap())
}

// DialPinned enforces the policy, pins the resolved address, and dials
// directly to it.
func (p *EgressPolicy) DialPinned(ctx context.Context, host string, port int, protocol string) (net.Conn, netip.Addr, error) {
	if port <= 0 || port > 65535 {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return nil, netip.Addr{}, fmt.Errorf("egress denied: invalid port %d", port)
	}
	addr, err := p.ResolveAndCheck(ctx, host)
	if err != nil {
		ipStr := ""
		if addr.IsValid() {
			ipStr = addr.String()
		}
		p.logDecision(host, port, ipStr, protocol, "deny", 0)
		return nil, addr, err
	}
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	dialFn := p.Dialer
	if dialFn == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	conn, err := dialFn(ctx, "tcp", target)
	if err != nil {
		p.logDecision(host, port, addr.String(), protocol, "error", 0)
		return nil, addr, err
	}
	return conn, addr, nil
}

func (p *EgressPolicy) logDecision(host string, port int, ip, protocol, decision string, n int64) {
	if p.Logger != nil {
		p.Logger.Log(EgressLogEntry{
			TaskID:     p.TaskID,
			Host:       host,
			Port:       port,
			ResolvedIP: ip,
			Protocol:   protocol,
			Decision:   decision,
			Bytes:      n,
		})
	}
}

// CheckURL validates a navigation or fetch URL against the task allowlist.
// Only http/https/ws/wss are permitted. Literal IPs must match the approved
// CIDRs (blocking IMDS, loopback, RFC1918 and arbitrary IPs); domains must
// match an approved suffix. Domains must also resolve, and every resolved
// address must be allowed: a lookup error or an empty answer is a denial, and
// so is a name answering a public address next to a private/IMDS/IPv6 one.
// CheckURL pins nothing, and the connection may be made by someone else (a
// proxy, the browser) that picks any of the answers.
func (p *EgressPolicy) CheckURL(ctx context.Context, rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("egress denied: empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("egress denied: invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("egress denied: scheme %q is not allowed in sandbox mode", scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("egress denied: URL %q has no host", rawURL)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !p.ipInScopeCIDR(addr) {
			return fmt.Errorf(scopeDeniedIPMsg+egressScopeHint, addr)
		}
		return nil
	}
	if !p.domainAllowed(host) {
		return fmt.Errorf(scopeDeniedDomainMsg+egressScopeHint, host)
	}
	// Every answer must be allowed: whoever connects may pick any of them.
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return fmt.Errorf("egress denied: dns lookup failed for %q: %v", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("egress denied: dns lookup for %q returned no addresses", host)
	}
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !p.ipInScopeCIDR(addr) && (isDefaultDeniedAddr(addr) || p.inNever(addr)) {
			return fmt.Errorf("egress denied: %q resolved to disallowed/private/IPv6 address %s", host, addr)
		}
	}
	return nil
}

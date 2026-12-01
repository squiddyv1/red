// Package netguard is the shared outbound address classifier. Notification
// delivery, remote MCP clients and the LLM endpoint/test handlers all decide
// whether a configured target may be dialled, and they must agree on the answer:
// a range one of them forgives is a bypass for the others.
//
// Two levels exist on purpose:
//
//   - IsSensitive is the delivery/MCP default. Only loopback, link-local
//     (including the cloud metadata addresses), unspecified, "this network",
//     multicast and metadata addresses are refused. Private networks are left to
//     the operator: a self-hosted Mattermost, an intranet SMTP relay or a LAN
//     model server are normal deployments.
//   - IsNonPublic is the strict model-endpoint policy: the sensitive ranges plus
//     RFC1918/ULA, carrier-grade NAT and the reserved/benchmarking blocks. The
//     LLM guard refuses anything non-public unless the exact host:port is
//     allow-listed.
//
// NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses are judged by the IPv4
// address they embed: on a NAT64 network every IPv4-only name resolves to
// 64:ff9b::/96, so refusing the whole prefix would break every public provider
// while still allowing an attacker to spell any IPv4 target in it.
package netguard

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
)

// Environment variables that open a guarded path.
const (
	// NotifyAllowLocalEnv lets notification delivery reach loopback/link-local
	// targets (a local SMTP relay is the usual reason).
	NotifyAllowLocalEnv = "ARTEX_NOTIFY_ALLOW_LOCAL"
	// MCPAllowLocalEnv lets remote MCP clients dial a loopback server. Unlike
	// notify's switch it exempts loopback only; metadata and link-local addresses
	// stay refused.
	MCPAllowLocalEnv = "ARTEX_MCP_ALLOW_LOCAL"
	// LLMPrivateEndpointsEnv is a comma-separated allow-list of exact host:port
	// entries the model guard may contact on a non-public address.
	LLMPrivateEndpointsEnv = "ARTEX_LLM_PRIVATE_ENDPOINTS"
)

// EnvTrue reports whether an environment switch asks for "on".
func EnvTrue(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	return v == "1" || strings.EqualFold(v, "true")
}

var (
	nat64Prefix      = netip.MustParsePrefix("64:ff9b::/96") // the low 32 bits name an IPv4 host
	sixToFourPrefix  = netip.MustParsePrefix("2002::/16")    // bits 16 to 47 name an IPv4 host
	nat64LocalPrefix = netip.MustParsePrefix("64:ff9b:1::/48")
	thisNetwork      = netip.MustParsePrefix("0.0.0.0/8")

	// Shared with private networks in practice (overlay networks, fake-IP
	// resolvers): an allow-listed model endpoint may sit here.
	sharedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT (RFC 6598)
		netip.MustParsePrefix("198.18.0.0/15"), // benchmarking (RFC 2544)
	}
	// Never a legitimate model endpoint.
	reservedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("192.0.0.0/24"), // IETF protocol assignments (RFC 6890)
		netip.MustParsePrefix("240.0.0.0/4"),  // reserved, and the limited broadcast address
	}
	metadataAddrs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), // cloud metadata (link-local)
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud metadata
		netip.MustParseAddr("168.63.129.16"),   // Azure WireServer
		netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS over IPv6
	}
)

func prefixesContain(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// EmbeddedIPv4 returns the IPv4 address a NAT64 or 6to4 address reaches.
func EmbeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.IsValid() || !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	switch {
	case nat64Prefix.Contains(addr):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFourPrefix.Contains(addr):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// Normalize strips the zone, unmaps IPv4-in-IPv6, and replaces NAT64/6to4
// addresses with the IPv4 address they embed, so every later check sees what
// the connection really reaches.
func Normalize(addr netip.Addr) netip.Addr {
	if !addr.IsValid() {
		return addr
	}
	addr = addr.Unmap().WithZone("")
	if v4, ok := EmbeddedIPv4(addr); ok {
		return v4
	}
	return addr
}

// IsMetadata reports whether addr is a known instance-metadata service.
func IsMetadata(addr netip.Addr) bool {
	addr = Normalize(addr)
	for _, m := range metadataAddrs {
		if addr == m {
			return true
		}
	}
	return false
}

// IsSensitive reports whether addr belongs to the ranges "not allowed for
// delivery by default": loopback, link-local, unspecified, "this network",
// multicast, instance metadata, and the local-use NAT64 prefix (RFC 8215, whose
// embedded address position is operator-chosen and cannot be judged).
func IsSensitive(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	raw := addr.Unmap().WithZone("")
	if nat64LocalPrefix.Contains(raw) {
		return true
	}
	addr = Normalize(raw)
	if IsMetadata(addr) || thisNetwork.Contains(addr) {
		return true
	}
	return addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast()
}

// IsNonPublic reports whether addr is not a public Internet address: the
// sensitive ranges plus RFC1918/ULA, carrier-grade NAT, benchmarking and the
// reserved blocks.
func IsNonPublic(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	raw := addr.Unmap().WithZone("")
	if nat64LocalPrefix.Contains(raw) {
		return true
	}
	addr = Normalize(raw)
	if IsSensitive(addr) || addr.IsPrivate() {
		return true
	}
	return prefixesContain(sharedPrefixes, addr) || prefixesContain(reservedPrefixes, addr)
}

// AllowlistedPrivate reports whether an endpoint listed in
// ARTEX_LLM_PRIVATE_ENDPOINTS may use addr: loopback, RFC1918/ULA, carrier-grade
// NAT or benchmarking ranges, but never link-local, metadata, unspecified,
// multicast or reserved addresses.
func AllowlistedPrivate(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	raw := addr.Unmap().WithZone("")
	if nat64LocalPrefix.Contains(raw) {
		return false
	}
	addr = Normalize(raw)
	if IsMetadata(addr) || thisNetwork.Contains(addr) {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() {
		return true
	}
	return prefixesContain(sharedPrefixes, addr)
}

// IsSensitiveIP is the net.IP form of IsSensitive, for callers that still hold
// an address from the standard library.
func IsSensitiveIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		addr, ok := netip.AddrFromSlice(v4)
		if !ok {
			return true
		}
		return IsSensitive(addr)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsSensitive(addr)
}

// NormalizeHost canonicalizes a host from a URL or allow-list entry: an IP
// literal in its canonical textual form, otherwise a lower-case name without the
// trailing root dot.
func NormalizeHost(host string) (string, bool) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return Normalize(addr).String(), true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.ContainsAny(host, " /\\@:") {
		return "", false
	}
	return host, true
}

// DialControl returns a net.Dialer.Control hook. The hook sees the address
// actually dialled (the resolved IP, not the configured name), so it also covers
// DNS rebinding and same-host redirects. It refuses when block reports true.
func DialControl(block func(netip.Addr) bool, refusal func(netip.Addr) error) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("cannot parse target address %q", host)
		}
		if block(addr) {
			return refusal(addr)
		}
		return nil
	}
}

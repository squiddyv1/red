package netguard

import (
	"net"
	"net/netip"
	"testing"
)

// TestClassifier pins the three questions the guards ask about one address. The
// table is the contract: a range added on one side without a conscious decision
// on the others fails here.
func TestClassifier(t *testing.T) {
	cases := []struct {
		addr string
		// sensitive = refused by notify/MCP delivery by default;
		// nonPublic = additionally refused as a model endpoint;
		// allowPrivate = may be used by a host:port in the model allow-list.
		sensitive bool
		nonPublic bool
		allowPriv bool
	}{
		// Loopback, in every spelling.
		{"127.0.0.1", true, true, true},
		{"127.1.2.3", true, true, true},
		{"::1", true, true, true},
		{"::ffff:127.0.0.1", true, true, true},

		// Private networks: not deliverable-sensitive, not public, allow-listable.
		{"10.0.0.5", false, true, true},
		{"172.16.3.4", false, true, true},
		{"192.168.1.10", false, true, true},
		{"fd00::1", false, true, true},

		// Carrier-grade NAT and benchmarking (shared with private nets in practice).
		{"100.64.0.1", false, true, true},
		{"100.127.255.254", false, true, true},
		{"198.18.0.5", false, true, true},

		// Link-local and metadata: never allowed, not even when allow-listed.
		{"169.254.169.254", true, true, false},
		{"169.254.1.1", true, true, false},
		{"fe80::1", true, true, false},
		{"100.100.100.200", true, true, false},
		{"168.63.129.16", true, true, false},
		{"fd00:ec2::254", true, true, false},

		// "This network", unspecified and multicast.
		{"0.0.0.0", true, true, false},
		{"0.1.2.3", true, true, false},
		{"::", true, true, false},
		{"224.0.0.1", true, true, false},
		{"ff02::1", true, true, false},

		// Reserved blocks: non-public, never allow-listed, but not delivery-sensitive.
		{"192.0.0.5", false, true, false},
		{"240.0.0.1", false, true, false},

		// Public.
		{"8.8.8.8", false, false, false},
		{"2606:4700::1111", false, false, false},

		// NAT64 and 6to4 are judged by the IPv4 address they embed.
		{"64:ff9b::8.8.8.8", false, false, false},
		{"64:ff9b::10.0.0.5", false, true, true},
		{"64:ff9b::169.254.169.254", true, true, false},
		{"64:ff9b::127.0.0.1", true, true, true},
		{"2002:808:808::", false, false, false},
		{"2002:a00:5::", false, true, true},
		{"2002:a9fe:a9fe::", true, true, false},

		// RFC 8215 local-use NAT64: the embedded address position is operator
		// chosen, so the whole prefix is refused.
		{"64:ff9b:1::1", true, true, false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		if got := IsSensitive(addr); got != tc.sensitive {
			t.Errorf("IsSensitive(%s) = %v, want %v", tc.addr, got, tc.sensitive)
		}
		if got := IsNonPublic(addr); got != tc.nonPublic {
			t.Errorf("IsNonPublic(%s) = %v, want %v", tc.addr, got, tc.nonPublic)
		}
		if got := AllowlistedPrivate(addr); got != tc.allowPriv {
			t.Errorf("AllowlistedPrivate(%s) = %v, want %v", tc.addr, got, tc.allowPriv)
		}
	}
}

func TestClassifierFailsClosed(t *testing.T) {
	if !IsSensitive(netip.Addr{}) || !IsNonPublic(netip.Addr{}) {
		t.Fatal("an invalid address must be treated as sensitive and non-public")
	}
	if AllowlistedPrivate(netip.Addr{}) {
		t.Fatal("an invalid address must not be allow-listable")
	}
	if !IsSensitiveIP(nil) {
		t.Fatal("a nil net.IP must be treated as sensitive")
	}
}

func TestEmbeddedIPv4(t *testing.T) {
	cases := map[string]string{
		"64:ff9b::10.0.0.5": "10.0.0.5",
		"2002:a00:5::":      "10.0.0.5",
		"64:ff9b::8.8.8.8":  "8.8.8.8",
		"2606:4700::1111":   "",
		"10.0.0.5":          "",
	}
	for raw, want := range cases {
		addr := netip.MustParseAddr(raw)
		got, ok := EmbeddedIPv4(addr)
		if want == "" {
			if ok {
				t.Errorf("EmbeddedIPv4(%s) = %s, want none", raw, got)
			}
			continue
		}
		if !ok || got.String() != want {
			t.Errorf("EmbeddedIPv4(%s) = %s, %v, want %s", raw, got, ok, want)
		}
	}
}

func TestIsSensitiveIP(t *testing.T) {
	if IsSensitiveIP(net.ParseIP("8.8.8.8")) {
		t.Error("a public IPv4 address must not be sensitive")
	}
	if !IsSensitiveIP(net.ParseIP("::ffff:169.254.169.254")) {
		t.Error("an IPv4-mapped metadata address must be sensitive")
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"Example.COM.", "example.com", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"::ffff:127.0.0.1", "127.0.0.1", true},
		{"64:ff9b::10.0.0.5", "10.0.0.5", true},
		{"host.docker.internal", "host.docker.internal", true},
		{"", "", false},
		{"a b", "", false},
		{"x/y", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeHost(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeHost(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

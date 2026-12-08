package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// tableResolver answers from a table; a name it does not know fails as a
// lookup error would.
func tableResolver(answers map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		ips, ok := answers[host]
		if !ok {
			return nil, errors.New("lookup " + host + ": no such host")
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

func dnsPolicy(t *testing.T, cidrs []string, answers map[string][]string) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, cidrs, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = tableResolver(answers)
	return p
}

// A name in scope whose lookup fails, or answers nothing, is refused: CheckURL
// cannot tell where the connection would go.
func TestCheckURLDeniesOnDNSError(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{"empty.allowed.example": {}})
	for _, u := range []string{"http://nxdomain.allowed.example/", "https://empty.allowed.example/x"} {
		err := p.CheckURL(context.Background(), u)
		if err == nil || !strings.Contains(err.Error(), "egress denied") {
			t.Fatalf("CheckURL(%s) = %v, want a denial", u, err)
		}
	}
}

// A name answering a public address next to a metadata or private one is
// refused in any order: the client or a proxy may connect to any answer.
func TestCheckURLDeniesDualAWithMetadata(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{
		"imds-first.allowed.example":   {"169.254.169.254", "93.184.216.34"},
		"public-first.allowed.example": {"93.184.216.34", "169.254.169.254"},
		"private.allowed.example":      {"93.184.216.34", "10.0.0.7"},
		"v6-imds.allowed.example":      {"93.184.216.34", "fd00:ec2::254"},
	})
	for _, host := range []string{"imds-first", "public-first", "private", "v6-imds"} {
		u := "http://" + host + ".allowed.example/latest/meta-data/"
		err := p.CheckURL(context.Background(), u)
		if err == nil || !strings.Contains(err.Error(), "egress denied") {
			t.Fatalf("CheckURL(%s) = %v, want a denial", u, err)
		}
	}
}

func TestCheckURLAllowsWhenEveryAnswerAllowed(t *testing.T) {
	p := dnsPolicy(t, []string{"10.0.0.0/24"}, map[string][]string{
		"public.allowed.example": {"93.184.216.34", "93.184.216.35"},
		"scoped.allowed.example": {"10.0.0.7", "93.184.216.34"},
	})
	for _, u := range []string{"http://public.allowed.example/", "http://scoped.allowed.example/"} {
		if err := p.CheckURL(context.Background(), u); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want allowed", u, err)
		}
	}
}

func TestCheckURLDNSDenialMessage(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{"empty.allowed.example": {}})
	ctx := context.Background()

	err := p.CheckURL(ctx, "http://empty.allowed.example/")
	if err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("CheckURL(empty answer) = %v, want a denial", err)
	}
	if strings.Contains(err.Error(), "<nil>") {
		t.Fatalf("CheckURL(empty answer) error = %q, must not print a nil error", err)
	}
	if !strings.Contains(err.Error(), "returned no addresses") {
		t.Fatalf("CheckURL(empty answer) error = %q, want the empty-answer message", err)
	}

	err = p.CheckURL(ctx, "http://nxdomain.allowed.example/")
	if err == nil || !strings.Contains(err.Error(), "lookup nxdomain.allowed.example: no such host") {
		t.Fatalf("CheckURL(lookup error) = %v, want the underlying lookup error", err)
	}
}

// A name answering a never-listed address is refused on both paths, even when
// the address is public.
func TestNeverListAppliesToResolvedNames(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{"wire.allowed.example": {"203.0.113.7"}})
	p.Never = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	if _, err := p.ResolveAndCheck(context.Background(), "wire.allowed.example"); err == nil {
		t.Fatal("ResolveAndCheck allowed a name answering a never-listed address")
	}
	if err := p.CheckURL(context.Background(), "https://wire.allowed.example/"); err == nil {
		t.Fatal("CheckURL allowed a name answering a never-listed address")
	}
}

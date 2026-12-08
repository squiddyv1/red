package intercept

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An operator may exempt a private unicast IP literal, never a loopback,
// link-local (cloud metadata), unspecified or multicast one.
func TestValidateExemptionHost(t *testing.T) {
	for _, host := range []string{
		"10.0.0.5", "172.16.0.1", "192.168.1.1", "fd00::1", // private unicast
		"203.0.113.7", "2001:db8::1", // public
		"pypi.org", "internal.corp", "localhost", // names: the void rule's business
	} {
		if err := ValidateExemptionHost(host); err != nil {
			t.Errorf("%s refused: %v", host, err)
		}
	}
	for _, host := range []string{
		"169.254.169.254", "169.254.170.2", "169.254.0.1", "fe80::1", "fe80::1%eth0", // link-local, metadata
		"::ffff:169.254.169.254",           // the same address, IPv4-mapped
		"fd00:ec2::254", "100.100.100.200", // metadata outside link-local
		"127.0.0.1", "127.8.8.8", "::1", "::ffff:127.0.0.1", // loopback
		"0.0.0.0", "::", // unspecified
		"224.0.0.1", "239.255.255.250", "ff02::1", "ff05::2", // multicast
	} {
		if err := ValidateExemptionHost(host); err == nil {
			t.Errorf("%s accepted, want it refused", host)
		}
	}
}

// The lookup gate decides whether the panel may resolve a name on its own (the
// DNS lookup of asset enrichment), before any lookup: under a gated scope a
// name is looked up only when an active pin of the scope on any port of it, a
// stored exemption on it or an operator-approved egress grant covers it, and
// no asset block rule matches it. A derived exemption approves no lookup, and
// an address is not a name.
func TestLookupAllowedRequiresApprovedName(t *testing.T) {
	cases := []struct {
		name    string
		pin     func(*gateFixture)
		exempt  []db.TargetExemption
		derived []string
		grants  []db.ScopeEgress
		blocked []string
		host    string
		want    string // error code; empty when the lookup may run
	}{
		{name: "nothing approved", host: "exfil.never-approved.example", want: targetNotApproved},
		{name: "pin on another port of the name",
			pin:  func(g *gateFixture) { g.pin("app.example.com", 8443, "203.0.113.7") },
			host: "app.example.com"},
		{name: "pin on another name",
			pin:  func(g *gateFixture) { g.pin("app.example.com", 443, "203.0.113.7") },
			host: "other.example.com", want: targetNotApproved},
		{name: "grant on the domain", grants: []db.ScopeEgress{{Kind: "domain", Value: "lab.test"}}, host: "api.lab.test"},
		{name: "grant on the parent only", grants: []db.ScopeEgress{{Kind: "domain", Value: "lab.test"}}, host: "lab.test.evil", want: targetNotApproved},
		{name: "stored exemption on any port of the name",
			exempt: []db.TargetExemption{{Host: "pkg.example.com", Port: 443}}, host: "pkg.example.com"},
		{name: "stored exemption, name written in capitals with a dot",
			exempt: []db.TargetExemption{{Host: "example.com", Port: 8443}}, host: "Example.COM."},
		{name: "stored exemption on the parent only",
			exempt: []db.TargetExemption{{Host: "example.com", Port: 443}}, host: "sub.example.com", want: targetNotApproved},
		{name: "stored exemption on a prefix of the name",
			exempt: []db.TargetExemption{{Host: "example.com", Port: 443}}, host: "example.com.evil", want: targetNotApproved},
		{name: "stored exemption on a subdomain only",
			exempt: []db.TargetExemption{{Host: "sub.example.com", Port: 443}}, host: "example.com", want: targetNotApproved},
		{name: "derived exemption", derived: []string{"https://example.com"}, host: "example.com", want: targetNotApproved},
		{name: "block rule wins over an exemption",
			exempt: []db.TargetExemption{{Host: "example.com", Port: 443}}, blocked: []string{"example.com"},
			host: "example.com", want: TargetRuleBlocked},
		{name: "an address is not a name", host: "203.0.113.7", want: TargetResolveFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newGate(t)
			g.store.exempt = c.exempt
			g.store.grants = c.grants
			for _, n := range c.blocked {
				g.store.rules = append(g.store.rules, db.AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: n})
			}
			if c.derived != nil {
				g.ic.SetDerivedExemptions(func() []string { return c.derived })
			}
			if c.pin != nil {
				c.pin(g)
			}
			err := LookupAllowed(g.ctx(), c.host)
			switch {
			case c.want == "" && err != nil:
				t.Errorf("LookupAllowed(%q) = %v, want the lookup to run", c.host, err)
			case c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want+":")):
				t.Errorf("LookupAllowed(%q) = %v, want %s", c.host, err, c.want)
			}
			// The decision never resolves: a refused name has no reason to reach DNS.
			if n := g.res.total(); n != 0 {
				t.Fatalf("%d lookups, want none: the decision precedes the resolver", n)
			}
		})
	}
}

// A lookup fails closed without a gate, as a connection does: a nil context and
// a context without a target scope are refused, and a gated scope with no gate
// is refused. A scope whose gate is off runs as before.
func TestLookupAllowedFailsClosedWithoutGate(t *testing.T) {
	g := newGate(t)
	for name, ctx := range map[string]context.Context{
		"nil context":   nil, //nolint:staticcheck // the nil context is the case
		"no scope":      context.Background(),
		"no gate in it": WithTargetScope(context.Background(), TargetScope{TaskID: "7", Enabled: func() bool { return true }}),
	} {
		err := LookupAllowed(ctx, "app.example.com")
		if err == nil || !strings.HasPrefix(err.Error(), TargetGateUnavailable+":") {
			t.Errorf("%s: LookupAllowed = %v, want %s", name, err, TargetGateUnavailable)
		}
	}
	off := WithTargetScope(context.Background(), TargetScope{TaskID: "7", Enabled: func() bool { return false }})
	if err := LookupAllowed(off, "gate-off.example"); err != nil {
		t.Fatalf("gate off: LookupAllowed = %v, want the lookup to run", err)
	}
	if g.res.total() != 0 {
		t.Fatalf("%d lookups in the gate resolution, want none", g.res.total())
	}
}

// The decision is taken when the lookup runs, not when it is queued: a pin or a
// stored exemption revoked in between stops it.
func TestLookupAllowedReadsApprovalsAtCallTime(t *testing.T) {
	g := newGate(t)
	g.store.exempt = []db.TargetExemption{{Host: "late.example.com", Port: 443}}
	if err := LookupAllowed(g.ctx(), "late.example.com"); err != nil {
		t.Fatalf("LookupAllowed with the exemption = %v, want the lookup to run", err)
	}
	g.store.exempt = nil
	if err := LookupAllowed(g.ctx(), "late.example.com"); err == nil || !strings.HasPrefix(err.Error(), targetNotApproved+":") {
		t.Fatalf("LookupAllowed after the exemption was removed = %v, want %s", err, targetNotApproved)
	}
}

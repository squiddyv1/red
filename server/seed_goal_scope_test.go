package server

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func listSeedScope(t *testing.T, g *gateServer, task *Task) []db.TaskScope {
	t.Helper()
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := g.m.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	return rows
}

func TestSeedApprovesLiteralIPTarget(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	g.s.seed(task, "exploit http://10.200.5.2:3000/x")

	rows := listSeedScope(t, g, task)
	found := false
	for _, row := range rows {
		if row.Kind == "ip" && row.Net == "10.200.5.2/32" {
			if !row.ApprovedByOperator || row.Reason != seedGoalScopeReason {
				t.Fatalf("literal target row not operator-approved: %+v", row)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("approved ip 10.200.5.2/32 missing from scope: %+v", rows)
	}
}

func TestSeedApprovesDomainTargetAndResolvedAddresses(t *testing.T) {
	g := newGateServer(t)
	g.s.seedLookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "dvwa.lab" {
			t.Fatalf("resolved unexpected host %q", host)
		}
		return []netip.Addr{
			netip.MustParseAddr("10.20.30.40"),
			netip.MustParseAddr("203.0.113.9"),
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("169.254.169.254"),
			netip.MustParseAddr("0.0.0.1"),
			netip.MustParseAddr("::1"),
			netip.MustParseAddr("fe80::1"),
		}, nil
	}
	task := g.newTask(t, db.TaskCreateOptions{})
	g.s.seed(task, "test https://dvwa.lab/login")

	rows := listSeedScope(t, g, task)
	domains := map[string]db.TaskScope{}
	nets := map[string]db.TaskScope{}
	for _, row := range rows {
		switch row.Kind {
		case "subdomain":
			domains[row.Domain] = row
		case "ip":
			nets[row.Net] = row
			nets[row.Value] = row
		}
	}
	dom, ok := domains["dvwa.lab"]
	if !ok || !dom.ApprovedByOperator || dom.Reason != seedGoalScopeReason {
		t.Fatalf("exact approved subdomain dvwa.lab missing: %+v", rows)
	}
	for _, want := range []string{"10.20.30.40/32", "203.0.113.9/32"} {
		row, ok := nets[want]
		if !ok || !row.ApprovedByOperator || row.Reason != "resolved address of the goal target dvwa.lab" {
			t.Fatalf("approved resolved ip %s missing: %+v", want, rows)
		}
	}
	for _, want := range []string{"127.0.0.1/32", "169.254.169.254/32", "0.0.0.1/32", "::1/128", "fe80::1/128"} {
		if _, ok := nets[want]; ok {
			t.Fatalf("denied address %s was approved: %+v", want, rows)
		}
	}
}

func TestSeedDomainResolverFailureKeepsOnlyDomainScope(t *testing.T) {
	g := newGateServer(t)
	g.s.seedLookupIP = func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("no dns")
	}
	task := g.newTask(t, db.TaskCreateOptions{})
	g.s.seed(task, "test https://unresolved.lab/")

	rows := listSeedScope(t, g, task)
	if len(rows) != 1 || rows[0].Kind != "subdomain" || rows[0].Domain != "unresolved.lab" || !rows[0].ApprovedByOperator {
		t.Fatalf("resolver failure should leave only the approved domain row: %+v", rows)
	}
}

func TestSeedSkipsGatewayAndUnparsableTargets(t *testing.T) {
	g := newGateServer(t)
	g.s.cfgMu.Lock()
	g.s.llmCfg.BaseURL = "https://gw.internal.example/v1"
	g.s.cfgMu.Unlock()

	task := g.newTask(t, db.TaskCreateOptions{})
	g.s.seed(task, "https://gw.internal.example/chat")
	g.s.seed(task, "investigate the application thoroughly")
	if rows := listSeedScope(t, g, task); len(rows) != 0 {
		t.Fatalf("gateway/unparsable target created scope rows: %+v", rows)
	}
}

func TestSeedGoalTargetEgressAllowsDomainAndResolvedIP(t *testing.T) {
	g := newGateServer(t)
	g.s.seedLookupIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("10.20.30.40"),
			netip.MustParseAddr("203.0.113.9"),
		}, nil
	}
	task := g.newTask(t, db.TaskCreateOptions{})
	g.s.seed(task, "test https://dvwa.lab/login")

	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	policy, err := sandbox.NewEgressPolicy(task.ID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	}
	ctx := context.Background()
	for _, raw := range []string{
		"https://dvwa.lab/login",
		"http://10.20.30.40:3000/x",
		"http://203.0.113.9/x",
	} {
		if err := policy.CheckURL(ctx, raw); err != nil {
			t.Fatalf("egress denied for the goal target %s: %v (domains=%v cidrs=%v)", raw, err, info.ScopeDomains, info.ScopeCIDRs)
		}
	}
}

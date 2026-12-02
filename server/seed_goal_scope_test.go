package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// operatorGoal marks a task as created by the operator (HTTP createTask), the
// only provenance whose target seed() may approve.
func operatorGoal(task *Task) *Task {
	if task != nil {
		task.goalFromOperator = true
	}
	return task
}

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
	g.s.seed(operatorGoal(task), "exploit http://10.200.5.2:3000/x", nil)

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
	g.s.seed(operatorGoal(task), "test https://dvwa.lab/login", nil)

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
	g.s.seed(operatorGoal(task), "test https://unresolved.lab/", nil)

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
	g.s.seed(operatorGoal(task), "https://gw.internal.example/chat", nil)
	g.s.seed(operatorGoal(task), "investigate the application thoroughly", nil)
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
	g.s.seed(operatorGoal(task), "test https://dvwa.lab/login", nil)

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

// findScope returns the row for kind/value (an ip row may be keyed by net or
// value).
func findScope(rows []db.TaskScope, kind, value string) (db.TaskScope, bool) {
	for _, row := range rows {
		if row.Kind != kind {
			continue
		}
		if row.Value == value || row.Net == value || row.Domain == value {
			return row, true
		}
	}
	return db.TaskScope{}, false
}

// A spawned task's goal is written by an agent, not the operator: with no caller
// sandbox context its parsed target is coverage-only and grants no egress.
func TestSeedAgentGoalWithNoCallerScopeIsCoverageOnly(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	g.s.seed(task, "exploit http://10.200.5.2:3000/x", nil)

	rows := listSeedScope(t, g, task)
	row, ok := findScope(rows, "ip", "10.200.5.2/32")
	if !ok {
		t.Fatalf("agent goal target row missing: %+v", rows)
	}
	if row.ApprovedByOperator || row.Source != "agent" || row.Reason != seedAgentGoalScopeReason {
		t.Fatalf("agent goal target must be coverage-only from source agent: %+v", row)
	}

	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("agent goal target leaked into egress scope: domains=%v cidrs=%v", info.ScopeDomains, info.ScopeCIDRs)
	}
	policy, err := sandbox.NewEgressPolicy(task.ID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckURL(context.Background(), "http://10.200.5.2/x"); err == nil {
		t.Fatal("egress to the agent-named target was allowed without an operator approval")
	}
}

// A spawned task inherits approval only for the target its caller can already
// reach: the caller-approved domain and CIDR are approved on the child, every
// other resolved address is coverage-only and grants the child no egress.
func TestSpawnTaskGoalInheritsOnlyCallerEgressScope(t *testing.T) {
	g := newGateServer(t)
	g.s.seedLookupIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("10.20.30.40"),
			netip.MustParseAddr("198.51.100.7"),
		}, nil
	}
	caller := g.newTask(t, db.TaskCreateOptions{})
	callerID := mustTaskID(t, caller.ID)
	if _, err := g.m.Assets().AddOperatorScope(callerID, "subdomain", "dvwa.lab", "caller approved"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.Assets().AddOperatorScope(callerID, "ip", "10.20.30.40", "caller approved"); err != nil {
		t.Fatal(err)
	}
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), caller.ID)
	ctx := agent.WithSandboxRunInfo(context.Background(), info)

	in, _ := json.Marshal(map[string]any{"description": "spawned scope child", "goal": "test https://dvwa.lab/login"})
	res, err := g.s.toolSpawnTask().Call(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	childID, found := strings.CutPrefix(res.Flatten(), "task created: ")
	if !found {
		t.Fatalf("spawn_task result: %q", res.Flatten())
	}
	g.cleanupTask(t, childID)
	child, ok := g.m.Task(childID)
	if !ok {
		t.Fatalf("spawned task %s not found", childID)
	}
	if child.goalFromOperator {
		t.Fatal("spawn_task goal must be agent-written, not operator-approved")
	}

	rows := listSeedScope(t, g, child)
	for _, tc := range []struct {
		kind, value string
		approved    bool
		reason      string
	}{
		{"subdomain", "dvwa.lab", true, seedAgentGoalScopeReason},
		{"ip", "10.20.30.40/32", true, "resolved address of the agent-spawned goal target dvwa.lab"},
		{"ip", "198.51.100.7/32", false, "resolved address of the agent-spawned goal target dvwa.lab"},
	} {
		row, ok := findScope(rows, tc.kind, tc.value)
		if !ok {
			t.Fatalf("%s %s missing from child scope: %+v", tc.kind, tc.value, rows)
		}
		if row.ApprovedByOperator != tc.approved || row.Reason != tc.reason {
			t.Fatalf("%s %s = approved=%v reason=%q, want approved=%v reason=%q: %+v",
				tc.kind, tc.value, row.ApprovedByOperator, row.Reason, tc.approved, tc.reason, row)
		}
		if !tc.approved && row.Source != "agent" {
			t.Fatalf("%s %s must be source agent: %+v", tc.kind, tc.value, row)
		}
	}

	childInfo := taskSandboxRunInfo(g.m.pg, t.TempDir(), childID)
	policy, err := sandbox.NewEgressPolicy(childID, childInfo.ScopeDomains, childInfo.ScopeCIDRs, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	}
	for _, raw := range []string{"https://dvwa.lab/login", "http://10.20.30.40/x"} {
		if err := policy.CheckURL(context.Background(), raw); err != nil {
			t.Fatalf("inherited target %s denied: %v (domains=%v cidrs=%v)", raw, err, childInfo.ScopeDomains, childInfo.ScopeCIDRs)
		}
	}
	if err := policy.CheckURL(context.Background(), "http://198.51.100.7/x"); err == nil {
		t.Fatal("egress to a target outside the caller's approved scope was allowed")
	}
}

// HTTP task creation marks the goal as operator-written; spawn_task leaves the
// zero value (agent goal), which is the fail-closed default.
func TestHTTPTaskCreationMarksOperatorGoal(t *testing.T) {
	g := newGateServer(t)
	g.s.seedLookupIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	}
	code, out := g.do(t, "POST", "/api/tasks", `{"description":"operator task","goal":"Probe https://op.example.com for unauthenticated data exposure and record one finding as evidence before stopping"}`)
	if code != 201 {
		t.Fatalf("create task: %d %+v", code, out)
	}
	id, _ := out["id"].(string)
	task, ok := g.m.Task(id)
	if !ok {
		t.Fatalf("created task %v not found", out["id"])
	}
	g.cleanupTask(t, task.ID)
	if !task.goalFromOperator {
		t.Fatal("HTTP-created task must carry the operator goal provenance")
	}
	row, ok := findScope(listSeedScope(t, g, task), "subdomain", "op.example.com")
	if !ok || !row.ApprovedByOperator {
		t.Fatalf("operator goal target must be approved: %+v", row)
	}
}

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// TestDomainInjectionSkipsTasklessExplorationTools reproduces the stale-binding
// path that made every worker's list_facts call fail: WorkerTools() does not
// contain list_facts, the tools row still binds it to worker, and ToolResolve used
// to inject the server-level registry copy — built from agent.NewToolSet(nil, "")
// with no ExplorationStore — into the worker's task run. That copy refuses every
// call with "requires a task context". The injection rule must leave it out, while
// task-less chat agents (Auto) keep receiving the asset/company tools they rely on.
//
// Pure: no PostgreSQL, no network.
func TestDomainInjectionSkipsTasklessExplorationTools(t *testing.T) {
	ts := agent.NewToolSet(nil, "")
	reg := map[string]actool.CoreTool{}
	for _, tool := range ts.AllDomainTools() {
		reg[tool.Name()] = tool
	}
	hasInstance := func(name string) bool { _, ok := reg[name]; return ok }

	rows := []*db.Tool{
		// The live-DB state: seeded defaults say mainagent+planner, worker was
		// re-bound out of band after the v1 unbind migration.
		{Key: "list_facts", Kind: "builtin", Enabled: true, Agents: []string{"mainagent", "planner", "worker"}},
		{Key: "add_hint", Kind: "builtin", Enabled: true, Agents: []string{"mainagent", "worker"}},
		{Key: "list_assets", Kind: "builtin", Enabled: true, Agents: []string{"mainagent", "planner", "worker", "auto", "pentest"}},
		{Key: "list_companies", Kind: "builtin", Enabled: true, Agents: []string{"planner", "auto", "pentest"}},
	}

	// Worker task run: the role's own base wins, and the task-less copies of
	// exploration-graph tools must not be appended.
	workerInjections := toolKeys(resolveDomainInjections(rows, "worker", ts.WorkerTools(), agent.RunInfo{TaskID: 42}, hasInstance))
	for _, banned := range []string{"list_facts", "add_hint"} {
		if contains(workerInjections, banned) {
			t.Fatalf("worker task run got a task-less %q injected; resolved list: %v", banned, workerInjections)
		}
	}
	if contains(workerInjections, "list_assets") {
		t.Fatalf("list_assets is already in WorkerTools and must not be injected twice: %v", workerInjections)
	}

	// The skipped instance is exactly the doomed one the model used to call.
	res, err := reg["list_facts"].Call(context.Background(), json.RawMessage(`{"q":"catalog","limit":10}`), nil)
	if err != nil {
		t.Fatalf("registry list_facts returned a transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "requires a task context") {
		t.Fatalf("registry list_facts should be the task-less doomed copy, got IsError=%v %q", res.IsError, res.Flatten())
	}

	// Auto (task-less chat agent) still gets asset/company tools from the registry.
	autoInjections := toolKeys(resolveDomainInjections(rows, "auto", actool.DefaultTools(), agent.RunInfo{}, hasInstance))
	for _, want := range []string{"list_assets", "list_companies"} {
		if !contains(autoInjections, want) {
			t.Fatalf("Auto must keep %q injectable, resolved list: %v", want, autoInjections)
		}
	}

	// Planner task run: list_facts is part of PlannerTools, so the per-task instance
	// stays authoritative and nothing is double-injected.
	plannerInjections := toolKeys(resolveDomainInjections(rows, "planner", ts.PlannerTools(), agent.RunInfo{TaskID: 42}, hasInstance))
	if contains(plannerInjections, "list_facts") {
		t.Fatalf("planner's own list_facts must not be shadowed by the registry copy: %v", plannerInjections)
	}

	// A tool with no registry instance (MCP/host/custom) is never injected here.
	if got := resolveDomainInjections([]*db.Tool{{Key: "mcp_status", Kind: "builtin", Enabled: true, Agents: []string{"worker"}}},
		"worker", nil, agent.RunInfo{TaskID: 42}, hasInstance); len(got) != 0 {
		t.Fatalf("non-domain tool injected: %v", toolKeys(got))
	}
}

func toolKeys(rows []*db.Tool) []string {
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Key)
	}
	return out
}

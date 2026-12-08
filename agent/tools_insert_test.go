package agent

import "testing"

// AllDomainTools feeds the server-level registry that injects any bound domain
// tool into an agent whose own ToolSet dropped it. Its ToolSet is task-less by
// construction, so a coverage-only tool registered there can only answer
// "requires a task context", and it re-injects record_coverage into a worker
// whose coverage_enabled=false already filtered it out (#892).
func TestAllDomainToolsExcludesCoverageOnly(t *testing.T) {
	ts := NewToolSet(nil, "")
	all := ts.AllDomainTools()
	names := map[string]bool{}
	for _, tool := range all {
		names[tool.Name()] = true
	}
	for name := range coverageOnlyTools {
		if names[name] {
			t.Fatalf("%s is in AllDomainTools; a task-less instance injects it into tasks with coverage off", name)
		}
	}
	// The registry still has to carry the rest; an empty list would make
	// injection a no-op and hide the bug rather than fix it.
	if len(all) == 0 {
		t.Fatal("AllDomainTools is empty")
	}
	for _, want := range []string{"insert_assets", "list_assets", "report_finding"} {
		if !names[want] {
			t.Fatalf("%s is missing from AllDomainTools", want)
		}
	}
}

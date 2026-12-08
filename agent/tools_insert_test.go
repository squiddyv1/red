package agent

import "testing"

// AllDomainTools feeds the server-level registry that injects a bound domain tool
// into an agent whose own ToolSet dropped it. Its ToolSet is task-less, so a
// coverage-only tool there can only answer "requires a task context" and gets
// re-injected into a run whose coverage_enabled=false filtered it out.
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

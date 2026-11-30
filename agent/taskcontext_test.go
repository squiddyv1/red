package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestRequiresTaskContextCoversExplorationTools guards the predicate the server's
// injection rule relies on: any domain tool whose handler refuses with the shared
// needExploration refusal must be listed, and every listed tool must actually fail
// without the run's task stores. A new readExpTool/writeExpTool added without the
// list entry would otherwise be injectable into worker/planner/mainagent runs as a
// callable-but-doomed tool — the list_facts failure mode.
func TestRequiresTaskContextCoversExplorationTools(t *testing.T) {
	ts := NewToolSet(nil, "")
	for _, tool := range ts.AllDomainTools() {
		res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatalf("%s returned a transport error: %v", tool.Name(), err)
		}
		// Direction 1: every needExploration-wrapped tool (and every other tool that
		// uses the shared wording) is listed.
		if res.IsError && strings.Contains(res.Flatten(), "requires a task context (exploration graph)") && !RequiresTaskContext(tool.Name()) {
			t.Errorf("%s refuses without a task but is missing from taskContextTools", tool.Name())
		}
		// Direction 2: everything listed really cannot run without the task stores.
		if RequiresTaskContext(tool.Name()) && !res.IsError {
			t.Errorf("%s is in taskContextTools but succeeded with nil stores", tool.Name())
		}
	}
	// Asset/company tools must stay injectable for the task-less Auto/custom path.
	for _, name := range []string{"list_assets", "list_companies", "insert_assets", "add_company_scope"} {
		if RequiresTaskContext(name) {
			t.Errorf("%s needs no task store and must remain injectable for Auto/custom", name)
		}
	}
}

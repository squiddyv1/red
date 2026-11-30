package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// graph_overview's findings_total / facts are the numbers the planner uses to
// judge how complete a task is, so they must be exact past the 1000-row window
// that renders finding_list / recent_facts. Before ticket 35 they were len() of
// that capped fetch and silently saturated at 1000.
func TestGraphOverviewTotalsExactPastFetchCap(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	expID, err := d.CreateExploration("overview totals regression", "count more than 1000 facts and findings")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })

	const overCap = 1001
	if _, err := d.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, state, origin)
SELECT $1, 'fact', jsonb_build_object('summary', 'regression fact ' || g), 'confirmed', 'worker'
FROM generate_series(1, $2) g`, expID, overCap); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, state, origin)
SELECT $1, 'finding', jsonb_build_object('summary', 'regression finding ' || g, 'severity', 'low'), 'confirmed', 'worker'
FROM generate_series(1, $2) g`, expID, overCap); err != nil {
		t.Fatal(err)
	}

	overview := NewToolSet(d.Exploration(expID), "planner").graphOverviewData()

	if got := overview["facts"]; got != overCap {
		t.Fatalf("facts=%v, want exact %d (totals must not saturate at the 1000-row fetch cap)", got, overCap)
	}
	if got := overview["findings_total"]; got != overCap {
		t.Fatalf("findings_total=%v, want exact %d (totals must not saturate at the 1000-row fetch cap)", got, overCap)
	}
	// The listed windows are still rendered from the capped fetch: only the total
	// VALUES were wrong, not the layout.
	if got := len(overview["recent_facts"].([]map[string]any)); got != 20 {
		t.Fatalf("recent_facts len=%d, want 20", got)
	}
	if got := len(overview["finding_list"].([]map[string]any)); got != 10 {
		t.Fatalf("finding_list len=%d, want 10", got)
	}
}

// TestGraphOverviewRefusesNilStore pins the store contract: graphOverviewData
// requires a non-nil exploration store, and the only nil-store ToolSet (the
// catalog's seed shell) can never reach it because graph_overview is built
// through readExpTool → needExploration, which refuses first.
func TestGraphOverviewRefusesNilStore(t *testing.T) {
	tool := NewToolSet(nil, "").graphOverview()
	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "requires a task context") {
		t.Fatalf("want the nil-store refusal from needExploration, got IsError=%v %q", res.IsError, res.Flatten())
	}
}

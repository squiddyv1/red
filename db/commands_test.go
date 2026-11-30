package db

import (
	"fmt"
	"testing"
	"time"
)

// TestListCommandsCountMatchesRowsForDuplicateResults pins the invariant that
// the returned total describes exactly the rows the data query pages through.
// The tool_use/tool_result join is 1:N, so the count must use the same join.
func TestListCommandsCountMatchesRowsForDuplicateResults(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("list-commands-count-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	toolUseID := fmt.Sprintf("tool-use-%d", stamp)
	if _, err := es.AppendActivity(Activity{Kind: "tool_use", Worker: "worker", Tool: "Bash", ToolUseID: toolUseID, Detail: `{"command":"ls"}`}); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{"first", "second"} {
		if _, err := es.AppendActivity(Activity{Kind: "tool_result", Worker: "worker", Tool: "Bash", ToolUseID: toolUseID, Detail: out}); err != nil {
			t.Fatal(err)
		}
	}

	records, total, err := d.ListCommands(&task.ExplorationID, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("data query returned %d rows, want 2", len(records))
	}
	if total != len(records) {
		t.Fatalf("count=%d disagrees with %d returned rows", total, len(records))
	}
}

// TestListCommandsDoesNotJoinResultsAcrossExplorations covers the join's
// missing exploration_id predicate: a result row in another exploration that
// happens to share the tool_use_id must not be paired with this exploration.
func TestListCommandsDoesNotJoinResultsAcrossExplorations(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	first, err := d.CreateTask(fmt.Sprintf("list-commands-first-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(first.ID) })
	second, err := d.CreateTask(fmt.Sprintf("list-commands-second-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(second.ID) })

	toolUseID := fmt.Sprintf("shared-tool-use-%d", stamp)
	firstStore := d.Exploration(first.ExplorationID)
	if _, err := firstStore.AppendActivity(Activity{Kind: "tool_use", Worker: "worker", Tool: "Bash", ToolUseID: toolUseID, Detail: `{"command":"ls"}`}); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{"first", "second"} {
		if _, err := firstStore.AppendActivity(Activity{Kind: "tool_result", Worker: "worker", Tool: "Bash", ToolUseID: toolUseID, Detail: out}); err != nil {
			t.Fatal(err)
		}
	}
	secondStore := d.Exploration(second.ExplorationID)
	if _, err := secondStore.AppendActivity(Activity{Kind: "tool_result", Worker: "worker", Tool: "Bash", ToolUseID: toolUseID, Detail: "other exploration"}); err != nil {
		t.Fatal(err)
	}

	records, total, err := d.ListCommands(&first.ExplorationID, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("data query returned %d rows, want the 2 results from this exploration only", len(records))
	}
	if total != len(records) {
		t.Fatalf("count=%d disagrees with %d returned rows", total, len(records))
	}
	for _, record := range records {
		if record.Output == "other exploration" {
			t.Fatalf("paired a tool_result from another exploration: %+v", record)
		}
	}
}

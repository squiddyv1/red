package agent

// C6 golden tests: every batch-capable write tool must keep its array-or-single
// result text byte-identical across the shared-helper refactor. Each tool is driven
// through its real handler with (a) a single item, (b) a batch containing one failing
// item, and (c) an empty input; the exact result text (including the JSON key order
// produced by encoding/json's sorted map keys) is asserted.

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func batchTestTask(t *testing.T, d *db.DB) *db.Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions("batch helper test", "batch helper test", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

// callToolText drives one tool and returns its raw result.
func callToolText(t *testing.T, tool actool.CoreTool, input string) actool.Result {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("%s: transport error: %v", tool.Name(), err)
	}
	return res
}

func assertText(t *testing.T, res actool.Result, want string) {
	t.Helper()
	if got := res.Flatten(); got != want {
		t.Fatalf("result text mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func assertToolError(t *testing.T, res actool.Result, want string) {
	t.Helper()
	if !res.IsError {
		t.Fatalf("want a tool error, got text %q", res.Flatten())
	}
	assertText(t, res, want)
}

// nodeIDByPayload finds the newest node of kind whose payload[key] == value.
func nodeIDByPayload(t *testing.T, store *db.ExplorationStore, kind, key, value string) int64 {
	t.Helper()
	nodes, err := store.ListByKind(kind, 1000)
	if err != nil {
		t.Fatalf("list %s nodes: %v", kind, err)
	}
	var id int64
	for _, n := range nodes {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		if s, _ := p[key].(string); s == value && n.ID > id {
			id = n.ID
		}
	}
	if id == 0 {
		t.Fatalf("no %s node with %s=%q", kind, key, value)
	}
	return id
}

func constraintID(t *testing.T, d *db.DB, task *db.Task, text string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`SELECT id FROM task_constraints WHERE exploration_id=$1 AND text=$2`,
		task.ExplorationID, text).Scan(&id); err != nil {
		t.Fatalf("query constraint %q: %v", text, err)
	}
	return id
}

func TestBatchToolsResultText(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := batchTestTask(t, d)
	store := d.Exploration(task.ExplorationID)

	newTools := func(worker string) *ToolSet {
		ts := NewToolSet(store, worker)
		ts.SetTaskID(task.ID)
		ts.SetAssetStore(d.Assets(), d.Companies())
		return ts
	}

	t.Run("add_intent", func(t *testing.T) {
		tool := newTools("planner").addIntent()

		assertText(t, callToolText(t, tool, `{"summary":"single direction"}`),
			fmt.Sprintf("intent created: %d", nodeIDByPayload(t, store, db.KindIntent, "summary", "single direction")))

		assertText(t, callToolText(t, tool, `{"intents":[{"summary":"batch direction one"},{"summary":"  "},{"summary":"batch direction two"}]}`),
			fmt.Sprintf(`{"errors":{"1":"summary must not be empty"},"ids":[%d,0,%d]}`,
				nodeIDByPayload(t, store, db.KindIntent, "summary", "batch direction one"),
				nodeIDByPayload(t, store, db.KindIntent, "summary", "batch direction two")))

		assertToolError(t, callToolText(t, tool, `{}`), "summary must not be empty")
	})

	t.Run("record_fact", func(t *testing.T) {
		tool := newTools("worker").recordFact()

		assertText(t, callToolText(t, tool, `{"summary":"single fact"}`),
			fmt.Sprintf("fact recorded: %d", nodeIDByPayload(t, store, db.KindFact, "summary", "single fact")))

		assertText(t, callToolText(t, tool, `{"facts":[{"summary":"batch fact one"},{"summary":""},{"summary":"batch fact two","detail":"d"}]}`),
			fmt.Sprintf(`{"errors":{"1":"summary must not be empty"},"ids":[%d,0,%d]}`,
				nodeIDByPayload(t, store, db.KindFact, "summary", "batch fact one"),
				nodeIDByPayload(t, store, db.KindFact, "summary", "batch fact two")))

		assertToolError(t, callToolText(t, tool, `{}`), "summary must not be empty")
	})

	t.Run("set_goals", func(t *testing.T) {
		tool := newTools("planner").setGoals()

		assertText(t, callToolText(t, tool, `{"text":"single goal"}`),
			fmt.Sprintf("goal added: %d", nodeIDByPayload(t, store, db.KindGoal, "text", "single goal")))

		assertText(t, callToolText(t, tool, `{"goals":[{"text":"batch goal one"},{"text":"   "},{"text":"batch goal two","vulnclass":"SQLi"}]}`),
			fmt.Sprintf(`{"errors":{"1":"text must not be empty"},"ids":[%d,0,%d]}`,
				nodeIDByPayload(t, store, db.KindGoal, "text", "batch goal one"),
				nodeIDByPayload(t, store, db.KindGoal, "text", "batch goal two")))

		assertToolError(t, callToolText(t, tool, `{}`), "text must not be empty")
	})

	t.Run("set_constraints", func(t *testing.T) {
		tool := newTools("planner").setConstraints()

		assertText(t, callToolText(t, tool, `{"text":"single constraint"}`),
			fmt.Sprintf("constraint added: %d", constraintID(t, d, task, "single constraint")))

		assertText(t, callToolText(t, tool, `{"constraints":[{"text":"batch constraint one"},{"text":""},{"text":"batch constraint two","type":"allow"}]}`),
			fmt.Sprintf(`{"errors":{"1":"text must not be empty"},"ids":[%d,0,%d]}`,
				constraintID(t, d, task, "batch constraint one"),
				constraintID(t, d, task, "batch constraint two")))

		assertToolError(t, callToolText(t, tool, `{}`), "text must not be empty")
	})

	t.Run("add_hint", func(t *testing.T) {
		tool := newTools("planner").addHint()

		assertText(t, callToolText(t, tool, `{"text":"single hint"}`),
			fmt.Sprintf("hint added: %d", nodeIDByPayload(t, store, db.KindHint, "text", "single hint")))

		assertText(t, callToolText(t, tool, `{"hints":[{"text":"batch hint one"},{"text":" "},{"text":"batch hint two"}]}`),
			fmt.Sprintf(`{"errors":{"1":"text must not be empty"},"ids":[%d,0,%d]}`,
				nodeIDByPayload(t, store, db.KindHint, "text", "batch hint one"),
				nodeIDByPayload(t, store, db.KindHint, "text", "batch hint two")))

		assertToolError(t, callToolText(t, tool, `{}`), "text must not be empty")
	})

	t.Run("add_task_scope", func(t *testing.T) {
		tool := newTools("planner").addTaskScope()

		assertText(t, callToolText(t, tool, `{"kind":"subdomain","value":"single.batch-scope.invalid","reason":"test"}`),
			`{"added":[{"company_id":null,"domain":"single.batch-scope.invalid","kind":"subdomain","net":"","value":""}]}`)

		assertText(t, callToolText(t, tool, `{"entries":[{"kind":"subdomain","value":"one.batch-scope.invalid"},{"kind":"bogus","value":"x"},{"kind":"ip","value":"10.11.12.13"}],"reason":"test"}`),
			`{"added":[{"company_id":null,"domain":"one.batch-scope.invalid","kind":"subdomain","net":"","value":""},{"company_id":null,"domain":"","kind":"ip","net":"10.11.12.13/32","value":""}],"errors":{"1":"unsupported kind: bogus (company/root_domain/subdomain/ip/cidr/icp/keyword)"}}`)

		assertText(t, callToolText(t, tool, `{}`),
			`{"added":null,"errors":{"0":"value must not be empty"}}`)
	})
}

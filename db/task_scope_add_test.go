package db

import (
	"fmt"
	"testing"
	"time"
)

// TestAddScopeReturnsStoredRow pins that the add helpers return the row as
// stored, not the pre-insert struct: a client that uses the returned id for a
// follow-up approve/delete must act on the real row. Covers a fresh operator
// entry, a repeated one, and an agent row promoted by an operator, for one
// domain kind and one ip kind.
func TestAddScopeReturnsStoredRow(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("scope add returns id", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	stamp := time.Now().UnixNano()
	findRow := func(kind, domain, net string) (TaskScope, bool) {
		t.Helper()
		rows, err := assets.ListTaskScope(task.ID)
		if err != nil {
			t.Fatalf("ListTaskScope: %v", err)
		}
		for _, row := range rows {
			if row.Kind != kind || (domain != "" && row.Domain != domain) || (net != "" && row.Net != net) {
				continue
			}
			return row, true
		}
		return TaskScope{}, false
	}

	type entry struct {
		kind   string
		value  string
		domain string
		net    string
	}
	freshDomain := fmt.Sprintf("a.add%d.invalid", stamp)
	freshIP := "192.0.2.10"
	agentDomain := fmt.Sprintf("b.add%d.invalid", stamp)
	agentIP := "192.0.2.11"

	// AddOperatorScope on a new entry returns its real id; adding it again
	// returns the same row.
	for _, e := range []entry{
		{"subdomain", freshDomain, freshDomain, ""},
		{"ip", freshIP, "", freshIP + "/32"},
	} {
		first, err := assets.AddOperatorScope(task.ID, e.kind, e.value, "operator fresh")
		if err != nil {
			t.Fatalf("%s: AddOperatorScope: %v", e.kind, err)
		}
		if first.ID == 0 {
			t.Fatalf("%s: fresh AddOperatorScope returned id 0", e.kind)
		}
		if first.TaskID != task.ID || first.Source != "manual" || first.Reason != "operator fresh" || !first.ApprovedByOperator {
			t.Fatalf("%s: returned row is not the stored row: %+v", e.kind, first)
		}
		row, ok := findRow(e.kind, e.domain, e.net)
		if !ok {
			t.Fatalf("%s: stored scope row not found in ListTaskScope", e.kind)
		}
		if row.ID != first.ID {
			t.Fatalf("%s: returned id %d, ListTaskScope shows %d", e.kind, first.ID, row.ID)
		}

		again, err := assets.AddOperatorScope(task.ID, e.kind, e.value, "operator again")
		if err != nil {
			t.Fatalf("%s: repeat AddOperatorScope: %v", e.kind, err)
		}
		if again.ID != first.ID {
			t.Fatalf("%s: repeat returned id %d, want %d", e.kind, again.ID, first.ID)
		}
	}

	// AddAgentScope then AddOperatorScope for the same entry keeps the id and
	// leaves the promoted row approved.
	for _, e := range []entry{
		{"subdomain", agentDomain, agentDomain, ""},
		{"ip", agentIP, "", agentIP + "/32"},
	} {
		agent, err := assets.AddAgentScope(task.ID, e.kind, e.value, "planner widened", "agent")
		if err != nil {
			t.Fatalf("%s: AddAgentScope: %v", e.kind, err)
		}
		if agent.ID == 0 || agent.ApprovedByOperator {
			t.Fatalf("%s: agent add returned %+v, want a stored unapproved row", e.kind, agent)
		}
		row, ok := findRow(e.kind, e.domain, e.net)
		if !ok {
			t.Fatalf("%s: agent scope row not found in ListTaskScope", e.kind)
		}
		if row.ID != agent.ID || row.ApprovedByOperator {
			t.Fatalf("%s: agent row %+v does not match ListTaskScope row %+v", e.kind, agent, row)
		}

		op, err := assets.AddOperatorScope(task.ID, e.kind, e.value, "operator approved")
		if err != nil {
			t.Fatalf("%s: AddOperatorScope after agent: %v", e.kind, err)
		}
		if op.ID != agent.ID {
			t.Fatalf("%s: promotion returned id %d, want %d", e.kind, op.ID, agent.ID)
		}
		if !op.ApprovedByOperator || op.Source != "manual" {
			t.Fatalf("%s: promoted row not approved/manual: %+v", e.kind, op)
		}
		row, ok = findRow(e.kind, e.domain, e.net)
		if !ok {
			t.Fatalf("%s: promoted scope row not found in ListTaskScope", e.kind)
		}
		if row.ID != agent.ID || !row.ApprovedByOperator || row.Source != "manual" {
			t.Fatalf("%s: ListTaskScope shows %+v, want id %d approved/manual", e.kind, row, agent.ID)
		}
	}
}

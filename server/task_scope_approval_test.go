package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestTaskScopeOperatorApprovalOverHTTP covers the operator approval surface:
// a scope row the agent added is coverage-only until the Approve endpoint (or an
// operator POST /scope) promotes it, and the approval is visible in the scope
// list the UI renders.
func TestTaskScopeOperatorApprovalOverHTTP(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	agentRow, err := g.m.Assets().AddAgentScope(taskID, "subdomain", "approve-me.example.com", "planner widened scope", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if agentRow.ApprovedByOperator {
		t.Fatalf("agent row must start coverage-only: %+v", agentRow)
	}
	scope, err := g.m.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var agentScopeID int64
	for _, row := range scope {
		if row.Domain == "approve-me.example.com" {
			agentScopeID = row.ID
		}
	}
	if agentScopeID == 0 {
		t.Fatalf("agent scope row not found: %+v", scope)
	}

	code, body := g.do(t, "GET", "/api/tasks/"+task.ID+"/scope", "")
	if code != 200 {
		t.Fatalf("scope list: %d %v", code, body)
	}
	rows, _ := body["scope"].([]any)
	found := false
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if int64(row["id"].(float64)) == agentScopeID {
			found = true
			if approved, _ := row["approved_by_operator"].(bool); approved {
				t.Fatalf("agent row already reported approved: %v", row)
			}
		}
	}
	if !found {
		t.Fatalf("agent scope row %d missing from the scope list: %v", agentScopeID, rows)
	}

	code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/scope/"+strconv.FormatInt(agentScopeID, 10)+"/approve", "")
	if code != 200 || body["ok"] != true {
		t.Fatalf("approve: %d %v", code, body)
	}
	scope, err = g.m.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range scope {
		if row.ID == agentScopeID && !row.ApprovedByOperator {
			t.Fatalf("approved row still coverage-only: %+v", row)
		}
	}
	// Approving an already-approved row has nothing left to do.
	if code, _ := g.do(t, "POST", "/api/tasks/"+task.ID+"/scope/"+strconv.FormatInt(agentScopeID, 10)+"/approve", ""); code != 404 {
		t.Fatalf("second approve status=%d, want 404", code)
	}

	code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/scope", `{"kind":"root_domain","value":"operator.example.com","reason":"operator added"}`)
	if code != 200 || body["approved_by_operator"] != true {
		t.Fatalf("operator add: %d %v, want an approved row", code, body)
	}
}

package db

import (
	"fmt"
	"strconv"
	"testing"
	"time"
)

// TestAgentScopeDoesNotGrantReadsUntilOperatorApproved pins the GHSA-53wc
// behavior ported from upstream 323a4ebf: an agent-written task_scope row is
// coverage-only, so the agent-facing scoped asset reads and the task's company
// list ignore it. Approving the same row — through the operator Add path or the
// row-level Approve helper — grants those reads.
func TestAgentScopeDoesNotGrantReadsUntilOperatorApproved(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("scope read approval", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("approval%d.invalid", stamp)
	host := "a." + root
	marker := fmt.Sprintf("appr%d", stamp)
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,page_title,last_seen)
		VALUES ('subdomain',$1,$2,$3,now()) RETURNING id`, host, root, marker).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{assetID}) })

	// The agent widens the task's scope through add_task_scope: coverage-only.
	agentScope, err := assets.AddAgentScope(task.ID, "subdomain", host, "planner widened scope", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if agentScope.ApprovedByOperator {
		t.Fatalf("agent row must not be operator-approved: %+v", agentScope)
	}
	if got, err := assets.QueryDSLInScope(marker, "", task.ID, 50, 0); err != nil {
		t.Fatal(err)
	} else if len(got) != 0 {
		t.Fatalf("agent-written scope leaked %d asset(s) into QueryDSLInScope", len(got))
	}
	if got, err := assets.GetByIDsInScope(task.ID, []int64{assetID}); err != nil {
		t.Fatal(err)
	} else if len(got) != 0 {
		t.Fatalf("agent-written scope leaked asset %d into GetByIDsInScope", assetID)
	}

	// A company row added by the agent must not expose that company to the task.
	companyID, _, err := companies.UpsertCompany(fmt.Sprintf("Scope Approval %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = companies.DeleteCompany(companyID) })
	agentCompany, err := assets.AddAgentScope(task.ID, "company", strconv.FormatInt(companyID, 10), "planner widened company", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if agentCompany.ApprovedByOperator {
		t.Fatalf("agent company row must not be operator-approved: %+v", agentCompany)
	}
	companyIDs, err := d.TaskCompanyIDs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range companyIDs {
		if id == companyID {
			t.Fatalf("agent-written company scope exposed company %d through TaskCompanyIDs", companyID)
		}
	}

	// The row-level Approve helper promotes the agent's subdomain row in place.
	rows, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var approvedID int64
	for _, row := range rows {
		if row.Kind == "subdomain" && row.Domain == host {
			approvedID = row.ID
		}
	}
	if approvedID == 0 {
		t.Fatalf("agent subdomain scope row not found: %+v", rows)
	}
	if ok, err := assets.ApproveTaskScope(task.ID, approvedID); err != nil || !ok {
		t.Fatalf("ApproveTaskScope: ok=%v err=%v", ok, err)
	}
	if got, err := assets.QueryDSLInScope(marker, "", task.ID, 50, 0); err != nil {
		t.Fatal(err)
	} else if len(got) != 1 || got[0].ID != assetID {
		t.Fatalf("approved scope did not surface asset %d: %+v", assetID, got)
	}
	if byID, err := assets.GetByIDsInScope(task.ID, []int64{assetID}); err != nil {
		t.Fatal(err)
	} else if len(byID) != 1 || byID[0].ID != assetID {
		t.Fatalf("approved scope did not surface asset %d by id: %+v", assetID, byID)
	}

	// The operator Add path promotes the agent's company row and records the
	// entry as operator-approved.
	if ts, err := assets.AddOperatorScope(task.ID, "company", strconv.FormatInt(companyID, 10), "operator approved"); err != nil || !ts.ApprovedByOperator {
		t.Fatalf("AddOperatorScope company: ts=%+v err=%v", ts, err)
	}
	companyIDs, err = d.TaskCompanyIDs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range companyIDs {
		if id == companyID {
			found = true
		}
	}
	if !found {
		t.Fatalf("operator-approved company scope missing from TaskCompanyIDs: %v", companyIDs)
	}
}

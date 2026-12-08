package server

import (
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func scopeHas(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// TestSandboxCompanyEgressFrozenAtApproval is the regression for GHSA-4m9x: an
// operator-approved company grant used to expand into whatever company_scope and
// attributed assets contained at run time, so the planner's add_company_scope
// could widen a task's sandbox egress after the operator decision. The grant is
// now frozen at approval; later inventory changes need a new operator decision.
func TestSandboxCompanyEgressFrozenAtApproval(t *testing.T) {
	g := newGateServer(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	approvedDom := "frozen-a-" + suffix + ".test"
	approvedCIDR := "198.51.100.0/24"
	compID, _, _, _, _, err := g.m.pg.Companies().CreateCompanyWithScope(
		"FrozenCo-"+suffix, "",
		[]db.ScopeInput{
			{Kind: "domain", Value: approvedDom},
			{Kind: "cidr", Value: approvedCIDR},
		},
		"test fixture",
		true)
	if err != nil {
		t.Fatalf("CreateCompanyWithScope: %v", err)
	}
	t.Cleanup(func() { _ = g.m.pg.Companies().DeleteCompany(compID) })

	as := g.m.Assets()
	runInfo := func(t *testing.T, taskID int64) (domains, cidrs []string) {
		t.Helper()
		info := taskSandboxRunInfo(g.m.pg, t.TempDir(), strconv.FormatInt(taskID, 10))
		return info.ScopeDomains, info.ScopeCIDRs
	}

	// Operator selects the company at task creation: the snapshot covers what the
	// company owns at that moment.
	task := g.newTask(t, db.TaskCreateOptions{CompanyIDs: []int64{compID}})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	domains, cidrs := runInfo(t, taskID)
	if !scopeHas(domains, approvedDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approved company grant missing at creation: domains=%v cidrs=%v", domains, cidrs)
	}

	// The planner (prompt-injected or not) widens the company after approval,
	// exactly as add_company_scope does.
	injectedDom := "frozen-b-" + suffix + ".test"
	if added, _, _, errs := g.m.pg.Companies().AddScope(compID, []string{injectedDom}, "agent widen after approval", false); added != 1 {
		t.Fatalf("agent company scope write: added=%d errs=%v", added, errs)
	}

	domains, cidrs = runInfo(t, taskID)
	if scopeHas(domains, injectedDom) {
		t.Fatalf("post-approval company write widened the sandbox egress: domains=%v", domains)
	}
	if !scopeHas(domains, approvedDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approved entries disappeared: domains=%v cidrs=%v", domains, cidrs)
	}

	// Re-approving the company is a new operator decision and refreshes the
	// snapshot with the operator-approved rules added since. The agent-written
	// rule is still not promoted.
	operatorDom := "frozen-c-" + suffix + ".test"
	if added, _, _, errs := g.m.pg.Companies().AddScope(compID, []string{operatorDom}, "operator widen after approval", true); added != 1 {
		t.Fatalf("operator company scope write: added=%d errs=%v", added, errs)
	}
	if ts, err := as.AddOperatorScope(taskID, "company", strconv.FormatInt(compID, 10), "operator re-approval"); err != nil || !ts.ApprovedByOperator {
		t.Fatalf("AddOperatorScope company: ts=%+v err=%v", ts, err)
	}
	domains, _ = runInfo(t, taskID)
	if !scopeHas(domains, operatorDom) {
		t.Fatalf("re-approval did not refresh the egress snapshot: domains=%v", domains)
	}
	if scopeHas(domains, injectedDom) {
		t.Fatalf("re-approval promoted an agent-written company scope rule: domains=%v", domains)
	}

	// AddOperatorScope on a task that did not select the company also snapshots.
	task2 := g.newTask(t, db.TaskCreateOptions{})
	task2ID, _ := strconv.ParseInt(task2.ID, 10, 64)
	if _, err := as.AddOperatorScope(task2ID, "company", strconv.FormatInt(compID, 10), "operator approval"); err != nil {
		t.Fatalf("AddOperatorScope on existing task: %v", err)
	}
	domains, cidrs = runInfo(t, task2ID)
	if !scopeHas(domains, approvedDom) || !scopeHas(domains, operatorDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approval snapshot incomplete: domains=%v cidrs=%v", domains, cidrs)
	}
	if scopeHas(domains, injectedDom) {
		t.Fatalf("approval promoted an agent-written company scope rule: domains=%v", domains)
	}

	// Removing the company grant revokes the materialized egress, so the proxy
	// does not stay open after the operator deletes the scope row.
	rows, err := as.ListTaskScope(task2ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	companyScopeID := int64(0)
	for _, r := range rows {
		if r.Kind == "company" && r.CompanyID != nil && *r.CompanyID == compID {
			companyScopeID = r.ID
		}
	}
	if companyScopeID == 0 {
		t.Fatal("company scope row not found")
	}
	if ok, err := as.DeleteTaskScope(task2ID, companyScopeID); err != nil || !ok {
		t.Fatalf("DeleteTaskScope: ok=%v err=%v", ok, err)
	}
	domains, cidrs = runInfo(t, task2ID)
	if len(domains) != 0 || len(cidrs) != 0 {
		t.Fatalf("revoked company grant still grants egress: domains=%v cidrs=%v", domains, cidrs)
	}
}

// TestSandboxCompanyEgressApproveExistingScope covers our task-scope approval
// endpoint path: promoting an agent-written company row to operator-approved must
// materialize the snapshot, or the newly approved grant would authorize nothing.
func TestSandboxCompanyEgressApproveExistingScope(t *testing.T) {
	g := newGateServer(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	dom := "approve-" + suffix + ".test"
	compID, _, _, _, _, err := g.m.pg.Companies().CreateCompanyWithScope(
		"ApproveCo-"+suffix, "",
		[]db.ScopeInput{{Kind: "domain", Value: dom}}, "test fixture",
		true)
	if err != nil {
		t.Fatalf("CreateCompanyWithScope: %v", err)
	}
	t.Cleanup(func() { _ = g.m.pg.Companies().DeleteCompany(compID) })

	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	as := g.m.Assets()
	if _, err := as.AddAgentScope(taskID, "company", strconv.FormatInt(compID, 10), "agent suggestion", "agent"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	scopeID := int64(0)
	for _, r := range rows {
		if r.Kind == "company" && r.CompanyID != nil && *r.CompanyID == compID {
			scopeID = r.ID
		}
	}
	if scopeID == 0 {
		t.Fatal("agent company scope row not found")
	}
	if ok, err := as.ApproveTaskScope(taskID, scopeID); err != nil || !ok {
		t.Fatalf("ApproveTaskScope: ok=%v err=%v", ok, err)
	}
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if !scopeHas(info.ScopeDomains, dom) {
		t.Fatalf("approved company grant missing from egress: %v", info.ScopeDomains)
	}
}

package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// GET /api/tasks/{id}/coverage carries the risk coverage ledger next to the asset
// coverage fields, and the Markdown report repeats its gaps. An unexamined goal
// class is a gap even when the worker recorded nothing for it.
func TestTaskCoverageCarriesRiskLedger(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("risk coverage API", "cover the goal class", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID) })
	if _, err := s.m.pg.Exploration(task.ExpID).AddGoal(map[string]any{"text": "test sqli", "vulnclass": "SQLi"}, "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.m.Assets().RecordRiskCoverage(taskID, db.RiskCoverageEntry{
		Surface: "/q", RiskArea: "sqli", Outcome: db.RiskOutcomeNoIssueFound, // no evidence → a gap
	}); err != nil {
		t.Fatal(err)
	}

	w := request(http.MethodGet, "/api/tasks/"+task.ID+"/coverage", "")
	if w.Code != 200 {
		t.Fatalf("coverage status=%d body=%s", w.Code, w.Body.String())
	}
	var cov struct {
		Enabled bool `json:"enabled"`
		Entries []struct {
			Surface  string `json:"surface"`
			RiskArea string `json:"risk_area"`
		} `json:"entries"`
		Gaps []struct {
			Kind     string `json:"kind"`
			Surface  string `json:"surface"`
			RiskArea string `json:"risk_area"`
		} `json:"gaps"`
		Completeness *struct {
			Complete bool   `json:"complete"`
			State    string `json:"state"`
		} `json:"completeness"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &cov); err != nil {
		t.Fatalf("decode coverage: %v\n%s", err, w.Body.String())
	}
	if !cov.Enabled || len(cov.Entries) != 1 || cov.Completeness == nil || cov.Completeness.State == "" {
		t.Fatalf("coverage ledger missing: %+v", cov)
	}
	var sawEvidence bool
	for _, g := range cov.Gaps {
		if g.Kind == db.RiskGapMissingEvidence && g.Surface == "/q" && g.RiskArea == "sqli" {
			sawEvidence = true
		}
	}
	if !sawEvidence {
		t.Fatalf("missing_evidence gap absent: %+v", cov.Gaps)
	}

	w = request(http.MethodGet, "/api/report?task="+task.ID, "")
	if w.Code != 200 {
		t.Fatalf("report status=%d body=%s", w.Code, w.Body.String())
	}
	for _, want := range []string{"## Risk coverage gaps", "- missing_evidence /q sqli", "open gaps: 1"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("report missing %q in\n%s", want, w.Body.String())
		}
	}
}

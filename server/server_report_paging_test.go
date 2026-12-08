package server

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A task with more than 1,000 findings must not lose the oldest ones from the
// deliverable: GET /api/report pages through them instead of stopping at the
// first fixed-limit page.
func TestTaskReportIncludesFindingsPastTheThousandCap(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		t.Fatal("fixture task missing")
	}
	// The fixture already recorded one finding; the critical one added first is
	// the oldest, so a single newest-first 1000-row page would drop it.
	if _, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "cwe-287", "name": "oldest-critical-finding", "severity": "critical", "summary": "oldest critical issue",
	}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		if _, err := task.Store.AddNode(db.KindFinding, map[string]any{
			"vulnclass": "cwe-200", "name": fmt.Sprintf("newer-low-%d", i), "severity": "low", "summary": "newer low issue",
		}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}

	w := request("GET", fmt.Sprintf("/api/report?task=%d", taskID), "")
	if w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	md := w.Body.String()
	if !strings.Contains(md, "- Confirmed findings: **1002**") {
		t.Fatalf("report does not count all 1002 findings:\n%s", md[:min(len(md), 400)])
	}
	if !strings.Contains(md, "oldest-critical-finding") {
		t.Fatal("the oldest critical finding was dropped from the report")
	}
}

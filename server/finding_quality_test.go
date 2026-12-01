package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The task report must state each finding's proof strength instead of asserting
// every claim bare, and the data comes from the standalone row, not the node
// payload (which has none of it).
func TestTaskReportCarriesFindingQuality(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	pg := s.m.pg
	var taskID int64
	if err := pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, "reproduced twice"); err != nil {
		t.Fatal(err)
	}
	const body = "## Overview\n\ncross-tenant read confirmed."
	if _, err := pg.SetFindingReportVersionByNodeID(context.Background(), f.NodeID, body, nil); err != nil {
		t.Fatal(err)
	}
	w := request("GET", fmt.Sprintf("/api/report?task=%d", taskID), "")
	if w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	md := w.Body.String()
	for _, want := range []string{
		"- **PoE level**: 3",
		"- **Verification**: Verified",
		"- **Verification note**: reproduced twice",
		"- **Proof**: no bound traffic evidence",
		"**Detailed report:**\n\n## Overview\n\ncross-tenant read confirmed.",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
}

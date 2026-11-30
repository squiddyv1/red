package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestScoreFindingDuplicateCases(t *testing.T) {
	base := findingFingerprint{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Summary:   "The q parameter is injectable and returns verbose database errors",
		AssetIDs:  []int64{1, 2},
	}

	tests := []struct {
		name     string
		other    findingFingerprint
		min, max float64
		wantZero bool
		wantText string
	}{
		{
			name:     "identical findings score one",
			other:    base,
			min:      1,
			max:      1,
			wantText: "same class (SQL Injection)",
		},
		{
			name: "near identical findings cross the review threshold",
			other: findingFingerprint{
				VulnClass: "SQL injection",
				Name:      "Error based SQL injection in the search API",
				Summary:   "The q parameter is injectable and returns verbose database errors on the search endpoint",
				AssetIDs:  []int64{1, 3},
			},
			min:      FindingDuplicateScoreThreshold,
			max:      0.95,
			wantText: "name/summary overlap",
		},
		{
			name: "different class never matches",
			other: findingFingerprint{
				VulnClass: "Reflected XSS",
				Name:      "Error-based SQL injection in the search API",
				Summary:   "The q parameter is injectable and returns verbose database errors",
				AssetIDs:  []int64{1, 2},
			},
			wantZero: true,
		},
		{
			name: "same class on a different endpoint is gated out",
			other: findingFingerprint{
				VulnClass: "IDOR",
				Name:      "Broken access control on the admin user list",
				Summary:   "Any authenticated user can list administrator accounts",
				AssetIDs:  []int64{11},
			},
			wantZero: true,
		},
		{
			name: "empty class without name or asset overlap is gated out",
			other: findingFingerprint{
				Name:    "Weak TLS configuration on the edge gateway",
				Summary: "TLS 1.0 and 3DES are still enabled",
			},
			wantZero: true,
		},
		{
			name: "empty class with equal names still gates in",
			other: findingFingerprint{
				Name:    "Default admin credentials",
				Summary: "The admin portal accepts admin/admin123",
			},
			min:      0.4,
			max:      0.5,
			wantText: "name/summary overlap",
		},
	}
	// The empty-class cases need an empty-class base.
	emptyBase := findingFingerprint{Name: "Default admin credentials", Summary: "The admin portal accepts admin/admin123"}
	emptyOther := findingFingerprint{Name: "Weak TLS configuration on the edge gateway", Summary: "TLS 1.0 and 3DES are still enabled"}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			from, to := base, test.other
			switch test.name {
			case "empty class without name or asset overlap is gated out":
				from, to = emptyBase, emptyOther
			case "empty class with equal names still gates in":
				from, to = emptyBase, emptyBase
			case "same class on a different endpoint is gated out":
				from = findingFingerprint{VulnClass: "IDOR", Name: "IDOR on the order detail endpoint", Summary: "Order identifiers can be swapped to read other customers' invoices", AssetIDs: []int64{10}}
			}
			score, reason := scoreFindingDuplicate(from, to)
			if test.wantZero {
				if score != 0 || reason != "" {
					t.Fatalf("want gated score 0, got %v (%q)", score, reason)
				}
				return
			}
			if score < test.min || score > test.max {
				t.Fatalf("score %v outside [%v,%v] (%q)", score, test.min, test.max, reason)
			}
			if test.wantText != "" && !strings.Contains(reason, test.wantText) {
				t.Fatalf("reason %q missing %q", reason, test.wantText)
			}
		})
	}
}

func TestScoreFindingDuplicateDisjointAssetsCap(t *testing.T) {
	// Same class and high text overlap, but explicitly different assets: capped
	// below the review threshold unless the names are identical.
	score, _ := scoreFindingDuplicate(
		findingFingerprint{VulnClass: "SSRF", Name: "SSRF in the image proxy", Summary: "The image proxy fetches arbitrary internal URLs", AssetIDs: []int64{1}},
		findingFingerprint{VulnClass: "SSRF", Name: "SSRF in the image proxy fetch", Summary: "The image proxy fetches arbitrary internal URLs", AssetIDs: []int64{2}},
	)
	if score > 0.55 {
		t.Fatalf("disjoint assets must cap the score, got %v", score)
	}

	identicalNameScore, _ := scoreFindingDuplicate(
		findingFingerprint{VulnClass: "SSRF", Name: "SSRF in the image proxy", Summary: "The image proxy fetches arbitrary internal URLs", AssetIDs: []int64{1}},
		findingFingerprint{VulnClass: "SSRF", Name: "SSRF in the image proxy", Summary: "The image proxy fetches arbitrary internal URLs", AssetIDs: []int64{2}},
	)
	if identicalNameScore <= 0.55 {
		t.Fatalf("identical names must bypass the disjoint-asset cap, got %v", identicalNameScore)
	}
}

type duplicateFixture struct {
	db      *DB
	taskID  int64
	expID   int64
	assetID []int64
}

func newDuplicateFixture(t *testing.T) *duplicateFixture {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	expID, err := d.CreateExploration("duplicate feature test", "duplicate feature test")
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	var taskID int64
	if err := d.QueryRow(`INSERT INTO tasks(name,description,goal,exploration_id) VALUES('duplicate feature test','duplicate feature test','duplicate feature test',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		d.Close()
		t.Fatal(err)
	}
	fixture := &duplicateFixture{db: d, taskID: taskID, expID: expID}
	for i := 0; i < 2; i++ {
		var assetID int64
		if err := d.QueryRow(`INSERT INTO assets(type,url) VALUES('endpoint',$1) RETURNING id`, fmt.Sprintf("https://duplicate.test/%d", i)).Scan(&assetID); err != nil {
			d.Close()
			t.Fatal(err)
		}
		fixture.assetID = append(fixture.assetID, assetID)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM traffic_evidence_snapshots WHERE id LIKE 'dup-test-%'`)
		for _, id := range fixture.assetID {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id)
		}
		d.Close()
	})
	return fixture
}

func (f *duplicateFixture) record(t *testing.T, in RecordFindingInput) *RecordedFinding {
	t.Helper()
	in.TaskID = f.taskID
	in.ExplorationID = f.expID
	if in.Worker == "" {
		in.Worker = "test"
	}
	var out *RecordedFinding
	err := f.db.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		var recordErr error
		out, recordErr = RecordFindingTx(context.Background(), tx, in, nil)
		return recordErr
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *duplicateFixture) pendingReview(t *testing.T) FindingDuplicateReview {
	t.Helper()
	reviews, err := f.db.ListPendingFindingDuplicates(f.taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(reviews) != 1 {
		t.Fatalf("pending reviews=%d, want 1", len(reviews))
	}
	return reviews[0]
}

func TestRecordFindingCreatesPendingDuplicateReview(t *testing.T) {
	fixture := newDuplicateFixture(t)
	primary := fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Severity:  SeverityMedium,
		Summary:   "The q parameter is injectable and returns verbose database errors",
		Evidence:  "GET /search?q=1' -> MSSQL error",
		AssetIDs:  []int64{fixture.assetID[0]},
	})
	if primary.DuplicateReview != nil {
		t.Fatal("the first finding must not create a review")
	}

	duplicate := fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error based SQL injection in the search API",
		Severity:  SeverityCritical,
		Summary:   "The q parameter is injectable and returns verbose database errors on the search endpoint",
		Evidence:  "sqlmap -u /search?q=1 --dbs -> acme_prod",
		AssetIDs:  []int64{fixture.assetID[0], fixture.assetID[1]},
	})
	if duplicate.DuplicateReview == nil {
		t.Fatal("near-identical finding did not create a duplicate review")
	}
	if duplicate.DuplicateReview.PrimaryFindingID != primary.FindingID {
		t.Fatalf("primary=%d, want %d", duplicate.DuplicateReview.PrimaryFindingID, primary.FindingID)
	}
	if duplicate.DuplicateReview.Score < FindingDuplicateScoreThreshold {
		t.Fatalf("score=%v below threshold", duplicate.DuplicateReview.Score)
	}

	review := fixture.pendingReview(t)
	if review.ID != duplicate.DuplicateReview.ReviewID || review.DuplicateFindingID != duplicate.FindingID || review.Status != FindingDuplicatePending {
		t.Fatalf("review=%+v", review)
	}
	if review.Reason == "" {
		t.Fatal("review reason is empty")
	}
}

func TestConsolidateFindingDuplicateMergesAndDeletes(t *testing.T) {
	fixture := newDuplicateFixture(t)
	primary := fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Severity:  SeverityMedium,
		Summary:   "The q parameter is injectable and returns verbose database errors",
		Evidence:  "GET /search?q=1' -> MSSQL error",
		AssetIDs:  []int64{fixture.assetID[0]},
	})
	duplicate := fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error based SQL injection in the search API",
		Severity:  SeverityCritical,
		Summary:   "The q parameter is injectable and returns verbose database errors on the search endpoint",
		Evidence:  "sqlmap -u /search?q=1 --dbs -> acme_prod",
		AssetIDs:  []int64{fixture.assetID[0], fixture.assetID[1]},
	})
	review := fixture.pendingReview(t)

	if _, err := fixture.db.Exec(`UPDATE findings SET report='Primary report body', status='pending' WHERE id=$1`, primary.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.db.Exec(`UPDATE findings SET report='Duplicate report body', status='confirmed' WHERE id=$1`, duplicate.FindingID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"dup-test-primary", "dup-test-shared", "dup-test-duplicate"} {
		if _, err := fixture.db.Exec(`INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES($1,$1,1,'https://duplicate.test/','GET',200,'','','','',0,0)`, id); err != nil {
			t.Fatal(err)
		}
	}
	for _, binding := range []struct {
		findingID int64
		snapshot  string
		position  int
	}{
		{primary.FindingID, "dup-test-primary", 0},
		{primary.FindingID, "dup-test-shared", 1},
		{duplicate.FindingID, "dup-test-shared", 0},
		{duplicate.FindingID, "dup-test-duplicate", 1},
	} {
		if _, err := fixture.db.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,'supporting','', $3)`, binding.findingID, binding.snapshot, binding.position); err != nil {
			t.Fatal(err)
		}
	}

	resolution, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resolution.PrimaryFindingID != primary.FindingID || resolution.RemovedFindingID != duplicate.FindingID {
		t.Fatalf("resolution=%+v", resolution)
	}

	merged, err := fixture.db.GetFinding(primary.FindingID)
	if err != nil || merged == nil {
		t.Fatalf("primary missing: %v", err)
	}
	if !strings.Contains(merged.Evidence, fmt.Sprintf("consolidated duplicate finding #%d", duplicate.FindingID)) ||
		!strings.Contains(merged.Evidence, "acme_prod") {
		t.Fatalf("evidence not merged: %q", merged.Evidence)
	}
	if !strings.Contains(merged.Report, "Primary report body") || !strings.Contains(merged.Report, "Duplicate report body") ||
		!strings.Contains(merged.Report, fmt.Sprintf("Consolidated duplicate finding #%d", duplicate.FindingID)) {
		t.Fatalf("report not merged: %q", merged.Report)
	}
	if merged.Severity != SeverityCritical || merged.Status != FindingConfirmed {
		t.Fatalf("severity/status=%s/%s", merged.Severity, merged.Status)
	}
	if !strings.Contains(merged.Summary, "on the search endpoint") {
		t.Fatalf("summary not merged: %q", merged.Summary)
	}
	if len(merged.AssetIDs) != 2 || merged.AssetIDs[0] != fixture.assetID[0] || merged.AssetIDs[1] != fixture.assetID[1] {
		t.Fatalf("assets=%v", merged.AssetIDs)
	}
	if merged.EvidenceVersion == 0 || merged.ReportEvidenceVersion != 0 {
		t.Fatalf("versions evidence=%d report=%d", merged.EvidenceVersion, merged.ReportEvidenceVersion)
	}

	if gone, err := fixture.db.GetFinding(duplicate.FindingID); err != nil || gone != nil {
		t.Fatalf("duplicate row still present: %+v %v", gone, err)
	}
	var duplicateNode int
	if err := fixture.db.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=$1`, duplicate.NodeID).Scan(&duplicateNode); err != nil || duplicateNode != 0 {
		t.Fatalf("duplicate node count=%d err=%v", duplicateNode, err)
	}

	var payloadSummary, payloadSeverity, payloadPOC string
	if err := fixture.db.QueryRow(`SELECT COALESCE(payload->>'summary',''), COALESCE(payload->>'severity',''), COALESCE(payload->'evidence'->>'poc','')
FROM exploration_nodes WHERE id=$1`, primary.NodeID).Scan(&payloadSummary, &payloadSeverity, &payloadPOC); err != nil {
		t.Fatal(err)
	}
	if payloadSummary != merged.Summary || payloadSeverity != SeverityCritical || !strings.Contains(payloadPOC, "acme_prod") {
		t.Fatalf("node payload summary=%q severity=%q poc=%q", payloadSummary, payloadSeverity, payloadPOC)
	}

	var anchors int
	if err := fixture.db.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1`, primary.NodeID).Scan(&anchors); err != nil || anchors != 2 {
		t.Fatalf("primary anchors=%d err=%v", anchors, err)
	}

	var movedSnapshot string
	var movedPosition int
	if err := fixture.db.QueryRow(`SELECT snapshot_id, position FROM finding_traffic_bindings WHERE finding_id=$1 AND snapshot_id='dup-test-duplicate'`, primary.FindingID).Scan(&movedSnapshot, &movedPosition); err != nil {
		t.Fatal("duplicate-only traffic binding was not moved:", err)
	}
	if movedSnapshot != "dup-test-duplicate" || movedPosition != 3 {
		t.Fatalf("moved binding=%s@%d", movedSnapshot, movedPosition)
	}
	var totalBindings int
	if err := fixture.db.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1`, primary.FindingID).Scan(&totalBindings); err != nil || totalBindings != 3 {
		t.Fatalf("primary bindings=%d err=%v", totalBindings, err)
	}
	var sharedBindings int
	if err := fixture.db.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE snapshot_id='dup-test-shared'`).Scan(&sharedBindings); err != nil || sharedBindings != 1 {
		t.Fatalf("shared binding rows=%d err=%v", sharedBindings, err)
	}

	var reviewRows int
	if err := fixture.db.QueryRow(`SELECT count(*) FROM finding_duplicate_reviews WHERE id=$1`, review.ID).Scan(&reviewRows); err != nil || reviewRows != 0 {
		t.Fatalf("review rows=%d err=%v (duplicate deletion must cascade)", reviewRows, err)
	}
	remaining, err := fixture.db.ListPendingFindingDuplicates(fixture.taskID)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("pending after consolidation=%v err=%v", remaining, err)
	}
}

func TestDismissFindingDuplicateKeepsBoth(t *testing.T) {
	fixture := newDuplicateFixture(t)
	primary := fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Severity:  SeverityMedium,
		Summary:   "The q parameter is injectable and returns verbose database errors",
		Evidence:  "evidence one",
	})
	duplicate := fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error based SQL injection in the search API",
		Severity:  SeverityHigh,
		Summary:   "The q parameter is injectable and returns verbose database errors on the search endpoint",
		Evidence:  "evidence two",
	})
	review := fixture.pendingReview(t)

	if err := fixture.db.DismissFindingDuplicate(review.ID); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := fixture.db.QueryRow(`SELECT status FROM finding_duplicate_reviews WHERE id=$1`, review.ID).Scan(&status); err != nil || status != FindingDuplicateKeptSeparate {
		t.Fatalf("status=%q err=%v", status, err)
	}
	for _, id := range []int64{primary.FindingID, duplicate.FindingID} {
		if f, err := fixture.db.GetFinding(id); err != nil || f == nil {
			t.Fatalf("finding %d must remain: %v", id, err)
		}
	}
	if pending, err := fixture.db.ListPendingFindingDuplicates(fixture.taskID); err != nil || len(pending) != 0 {
		t.Fatalf("pending after dismiss=%v err=%v", pending, err)
	}
	if err := fixture.db.DismissFindingDuplicate(review.ID); !errors.Is(err, ErrFindingDuplicateReviewResolved) {
		t.Fatalf("second dismiss err=%v", err)
	}
	if _, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID); !errors.Is(err, ErrFindingDuplicateReviewResolved) {
		t.Fatalf("consolidate after dismiss err=%v", err)
	}
	if err := fixture.db.DismissFindingDuplicate(0); !errors.Is(err, ErrFindingDuplicateReviewNotFound) {
		t.Fatalf("unknown review err=%v", err)
	}
}

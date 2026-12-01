package db

import (
	"context"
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
	task, err := d.CreateTask("duplicate feature test", "duplicate feature test", nil, 0, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	fixture := &duplicateFixture{db: d, taskID: task.ID, expID: task.ExplorationID}
	for i := 0; i < 2; i++ {
		var assetID int64
		if err := d.QueryRow(`INSERT INTO assets(type,url) VALUES('endpoint',$1) RETURNING id`, fmt.Sprintf("https://duplicate-%d.test/%d", task.ID, i)).Scan(&assetID); err != nil {
			d.Close()
			t.Fatal(err)
		}
		fixture.assetID = append(fixture.assetID, assetID)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM finding_duplicate_reviews WHERE task_id=$1`, task.ID)
		for _, id := range fixture.assetID {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id)
		}
		_, _ = d.DeleteTaskCascade(task.ID, true, true)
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
	out, err := f.db.Exploration(f.expID).RecordFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *duplicateFixture) pendingReviews(t *testing.T) []FindingDuplicateReview {
	t.Helper()
	reviews, err := f.db.ListPendingFindingDuplicates(context.Background(), f.taskID)
	if err != nil {
		t.Fatal(err)
	}
	return reviews
}

func (f *duplicateFixture) pendingReview(t *testing.T) FindingDuplicateReview {
	t.Helper()
	reviews := f.pendingReviews(t)
	if len(reviews) != 1 {
		t.Fatalf("pending reviews=%d, want 1", len(reviews))
	}
	return reviews[0]
}

func recordNearDuplicatePair(t *testing.T, f *duplicateFixture) (*RecordedFinding, *RecordedFinding) {
	t.Helper()
	primary := f.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Severity:  SeverityMedium,
		Summary:   "The q parameter is injectable and returns verbose database errors",
		Evidence:  "GET /search?q=1' -> MSSQL error",
		AssetIDs:  []int64{f.assetID[0]},
	})
	duplicate := f.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error based SQL injection in the search API",
		Severity:  SeverityCritical,
		Summary:   "The q parameter is injectable and returns verbose database errors on the search endpoint",
		Evidence:  "sqlmap -u /search?q=1 --dbs -> acme_prod",
		AssetIDs:  []int64{f.assetID[0], f.assetID[1]},
	})
	return primary, duplicate
}

func TestRecordFindingCreatesPendingDuplicateReview(t *testing.T) {
	fixture := newDuplicateFixture(t)
	primary, duplicate := recordNearDuplicatePair(t, fixture)

	if primary.DuplicateReview != nil {
		t.Fatal("the first finding must not create a review")
	}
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
	if review.PrimaryFindingID != primary.FindingID {
		t.Fatalf("review primary=%d, want %d", review.PrimaryFindingID, primary.FindingID)
	}
}

func TestRecordFindingDuplicateDetectionStaysInTask(t *testing.T) {
	fixture := newDuplicateFixture(t)
	fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Severity:  SeverityMedium,
		Summary:   "The q parameter is injectable and returns verbose database errors",
		AssetIDs:  []int64{fixture.assetID[0]},
	})

	other, err := fixture.db.CreateTask("other duplicate task", "other", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = fixture.db.Exec(`DELETE FROM finding_duplicate_reviews WHERE task_id=$1`, other.ID)
		_, _ = fixture.db.DeleteTaskCascade(other.ID, true, true)
	})
	out, err := fixture.db.Exploration(other.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{
		TaskID: other.ID, VulnClass: "SQL Injection",
		Name:     "Error-based SQL injection in the search API",
		Severity: SeverityMedium,
		Summary:  "The q parameter is injectable and returns verbose database errors",
		AssetIDs: []int64{fixture.assetID[0]},
		Worker:   "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.DuplicateReview != nil {
		t.Fatalf("cross-task finding created a review: %+v", out.DuplicateReview)
	}
	reviews, err := fixture.db.ListPendingFindingDuplicates(context.Background(), other.ID)
	if err != nil || len(reviews) != 0 {
		t.Fatalf("other task reviews=%v err=%v", reviews, err)
	}
}

func TestRecordFindingDissimilarDoesNotCreateReview(t *testing.T) {
	fixture := newDuplicateFixture(t)
	fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Severity:  SeverityMedium,
		Summary:   "The q parameter is injectable and returns verbose database errors",
		AssetIDs:  []int64{fixture.assetID[0]},
	})
	out := fixture.record(t, RecordFindingInput{
		VulnClass: "Reflected XSS",
		Name:      "Stored XSS in the profile bio field",
		Severity:  SeverityLow,
		Summary:   "The biography accepts unescaped markup",
		AssetIDs:  []int64{fixture.assetID[1]},
	})
	if out.DuplicateReview != nil {
		t.Fatalf("dissimilar finding created a review: %+v", out.DuplicateReview)
	}
	if reviews := fixture.pendingReviews(t); len(reviews) != 0 {
		t.Fatalf("pending reviews=%v", reviews)
	}
}

func TestRecordFindingSurvivesDetectionFailure(t *testing.T) {
	fixture := newDuplicateFixture(t)
	first := fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Severity:  SeverityMedium,
		Summary:   "The q parameter is injectable and returns verbose database errors",
		AssetIDs:  []int64{fixture.assetID[0]},
	})

	// Break the detection write only: the findings INSERT must still commit.
	if _, err := fixture.db.Exec(`ALTER TABLE finding_duplicate_reviews RENAME TO finding_duplicate_reviews_missing`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = fixture.db.Exec(`ALTER TABLE IF EXISTS finding_duplicate_reviews_missing RENAME TO finding_duplicate_reviews`)
	})
	second := fixture.record(t, RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error based SQL injection in the search API",
		Severity:  SeverityCritical,
		Summary:   "The q parameter is injectable and returns verbose database errors on the search endpoint",
		AssetIDs:  []int64{fixture.assetID[0], fixture.assetID[1]},
	})
	if second.FindingID == 0 || second.DuplicateReview != nil {
		t.Fatalf("finding=%+v", second)
	}
	for _, id := range []int64{first.FindingID, second.FindingID} {
		f, err := fixture.db.GetFinding(id)
		if err != nil || f == nil {
			t.Fatalf("finding %d lost after detection failure: %v", id, err)
		}
	}
}

func TestConsolidateFindingDuplicateMerges(t *testing.T) {
	fixture := newDuplicateFixture(t)
	primary, duplicate := recordNearDuplicatePair(t, fixture)
	review := fixture.pendingReview(t)

	snapshots := []string{"primary", "shared", "duplicate"}
	for _, name := range snapshots {
		id := fmt.Sprintf("dup-test-%s-%d", name, fixture.taskID)
		if _, err := fixture.db.Exec(`INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES($1,$1,1,'https://duplicate.test/','GET',200,'','','','',0,0)`, id); err != nil {
			t.Fatal(err)
		}
	}
	snapshotID := func(name string) string { return fmt.Sprintf("dup-test-%s-%d", name, fixture.taskID) }
	for _, binding := range []struct {
		findingID int64
		snapshot  string
		position  int
	}{
		{primary.FindingID, snapshotID("primary"), 0},
		{primary.FindingID, snapshotID("shared"), 1},
		{duplicate.FindingID, snapshotID("shared"), 0},
		{duplicate.FindingID, snapshotID("duplicate"), 1},
	} {
		if _, err := fixture.db.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,'supporting','', $3)`, binding.findingID, binding.snapshot, binding.position); err != nil {
			t.Fatal(err)
		}
	}

	before, err := fixture.db.GetFinding(primary.FindingID)
	if err != nil || before == nil {
		t.Fatalf("primary missing before consolidation: %v", err)
	}

	result, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID)
	if err != nil {
		t.Fatal(err)
	}
	if result.PrimaryFindingID != primary.FindingID || result.DuplicateFindingID != duplicate.FindingID {
		t.Fatalf("result=%+v", result)
	}

	merged, err := fixture.db.GetFinding(primary.FindingID)
	if err != nil || merged == nil {
		t.Fatalf("primary missing: %v", err)
	}
	if !strings.Contains(merged.Evidence, fmt.Sprintf("--- Consolidated from finding #%d ---", duplicate.FindingID)) ||
		!strings.Contains(merged.Evidence, "acme_prod") {
		t.Fatalf("evidence not merged: %q", merged.Evidence)
	}
	if merged.Severity != SeverityCritical {
		t.Fatalf("severity=%s, want critical", merged.Severity)
	}
	wantAssets := sortedAssetUnion([]int64{fixture.assetID[0]}, []int64{fixture.assetID[0], fixture.assetID[1]})
	if len(merged.AssetIDs) != len(wantAssets) {
		t.Fatalf("assets=%v, want %v", merged.AssetIDs, wantAssets)
	}
	for i := range wantAssets {
		if merged.AssetIDs[i] != wantAssets[i] {
			t.Fatalf("assets=%v, want %v", merged.AssetIDs, wantAssets)
		}
	}
	if merged.EvidenceVersion != before.EvidenceVersion+1 {
		t.Fatalf("evidence version=%d, want %d", merged.EvidenceVersion, before.EvidenceVersion+1)
	}

	// The duplicate is retained, flagged and linked — never deleted.
	dupRow, err := fixture.db.GetFinding(duplicate.FindingID)
	if err != nil || dupRow == nil {
		t.Fatalf("duplicate row must remain: %+v %v", dupRow, err)
	}
	if dupRow.Status != FindingDuplicate {
		t.Fatalf("duplicate status=%q", dupRow.Status)
	}
	if dupRow.DuplicateOf == nil || *dupRow.DuplicateOf != primary.FindingID {
		t.Fatalf("duplicate_of=%v, want %d", dupRow.DuplicateOf, primary.FindingID)
	}

	// Bindings: the duplicate's unique snapshot is copied after the primary's
	// last position; the shared snapshot stays a single primary row.
	var copiedPosition int
	if err := fixture.db.QueryRow(`SELECT position FROM finding_traffic_bindings WHERE finding_id=$1 AND snapshot_id=$2`,
		primary.FindingID, snapshotID("duplicate")).Scan(&copiedPosition); err != nil {
		t.Fatal("duplicate traffic binding was not copied:", err)
	}
	if copiedPosition != 2 {
		t.Fatalf("copied binding position=%d, want 2", copiedPosition)
	}
	var primaryBindings, sharedRows, duplicateBindings int
	if err := fixture.db.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1`, primary.FindingID).Scan(&primaryBindings); err != nil {
		t.Fatal(err)
	}
	if err := fixture.db.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE snapshot_id=$1`, snapshotID("shared")).Scan(&sharedRows); err != nil {
		t.Fatal(err)
	}
	if err := fixture.db.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1`, duplicate.FindingID).Scan(&duplicateBindings); err != nil {
		t.Fatal(err)
	}
	if primaryBindings != 3 || sharedRows != 2 || duplicateBindings != 2 {
		t.Fatalf("primary=%d shared=%d duplicate=%d bindings", primaryBindings, sharedRows, duplicateBindings)
	}

	// Anchors: the primary node gained the duplicate-only asset.
	var anchors int
	if err := fixture.db.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1`, primary.NodeID).Scan(&anchors); err != nil {
		t.Fatal(err)
	}
	if anchors != 2 {
		t.Fatalf("primary anchors=%d, want 2", anchors)
	}

	// The task view renders the primary's merged severity/evidence from its node.
	var payloadSeverity, payloadPOC string
	if err := fixture.db.QueryRow(`SELECT COALESCE(payload->>'severity',''), COALESCE(payload->'evidence'->>'poc','')
FROM exploration_nodes WHERE id=$1`, primary.NodeID).Scan(&payloadSeverity, &payloadPOC); err != nil {
		t.Fatal(err)
	}
	if payloadSeverity != SeverityCritical || !strings.Contains(payloadPOC, "acme_prod") {
		t.Fatalf("node payload severity=%q poc=%q", payloadSeverity, payloadPOC)
	}

	var reviewStatus string
	var resolved bool
	if err := fixture.db.QueryRow(`SELECT status, resolved_at IS NOT NULL FROM finding_duplicate_reviews WHERE id=$1`, review.ID).Scan(&reviewStatus, &resolved); err != nil {
		t.Fatal(err)
	}
	if reviewStatus != FindingDuplicateConsolidated || !resolved {
		t.Fatalf("review status=%q resolved=%v", reviewStatus, resolved)
	}

	// Resolving twice is a conflict, not a second merge.
	if _, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID); !errors.Is(err, ErrFindingDuplicateReviewResolved) {
		t.Fatalf("second consolidate err=%v", err)
	}
}

func TestConsolidateFindingDuplicateRefusesActiveRetest(t *testing.T) {
	fixture := newDuplicateFixture(t)
	_, duplicate := recordNearDuplicatePair(t, fixture)
	review := fixture.pendingReview(t)

	if _, err := fixture.db.Exec(`INSERT INTO finding_retests(finding_id,status,snapshot) VALUES($1,'pending','{}')`, duplicate.FindingID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = fixture.db.Exec(`DELETE FROM finding_retests WHERE finding_id=$1`, duplicate.FindingID) })

	if _, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID); !errors.Is(err, ErrFindingDuplicateRetestActive) {
		t.Fatalf("consolidate with active retest err=%v", err)
	}
	if reviews := fixture.pendingReviews(t); len(reviews) != 1 {
		t.Fatalf("review must stay pending, got %v", reviews)
	}
	if f, _ := fixture.db.GetFinding(duplicate.FindingID); f == nil || f.Status == FindingDuplicate {
		t.Fatalf("duplicate must be untouched: %+v", f)
	}
}

func TestKeepFindingDuplicateKeepsBoth(t *testing.T) {
	fixture := newDuplicateFixture(t)
	primary, duplicate := recordNearDuplicatePair(t, fixture)
	review := fixture.pendingReview(t)

	if err := fixture.db.KeepFindingDuplicate(context.Background(), review.ID); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := fixture.db.QueryRow(`SELECT status FROM finding_duplicate_reviews WHERE id=$1`, review.ID).Scan(&status); err != nil || status != FindingDuplicateKeptSeparate {
		t.Fatalf("status=%q err=%v", status, err)
	}
	for _, id := range []int64{primary.FindingID, duplicate.FindingID} {
		if f, err := fixture.db.GetFinding(id); err != nil || f == nil || f.Status == FindingDuplicate || f.DuplicateOf != nil {
			t.Fatalf("finding %d must remain untouched: %+v %v", id, f, err)
		}
	}
	if pending := fixture.pendingReviews(t); len(pending) != 0 {
		t.Fatalf("pending after keep=%v", pending)
	}
	if err := fixture.db.KeepFindingDuplicate(context.Background(), review.ID); !errors.Is(err, ErrFindingDuplicateReviewResolved) {
		t.Fatalf("second keep err=%v", err)
	}
	if _, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID); !errors.Is(err, ErrFindingDuplicateReviewResolved) {
		t.Fatalf("consolidate after keep err=%v", err)
	}
	if err := fixture.db.KeepFindingDuplicate(context.Background(), 0); !errors.Is(err, ErrFindingDuplicateReviewNotFound) {
		t.Fatalf("unknown review err=%v", err)
	}
	if _, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), 0); !errors.Is(err, ErrFindingDuplicateReviewNotFound) {
		t.Fatalf("unknown consolidate err=%v", err)
	}
}

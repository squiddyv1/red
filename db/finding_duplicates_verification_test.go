package db

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// Consolidation keeps the stronger verification claim and never fabricates one:
// a verified duplicate promotes an unverified primary, a verified primary is
// untouched, and two unverified rows stay unverified with only the higher POE
// level carried over.
func TestConsolidateFindingDuplicateVerification(t *testing.T) {
	t.Run("verified duplicate promotes primary", func(t *testing.T) {
		fixture := newDuplicateFixture(t)
		primary, duplicate := recordNearDuplicatePair(t, fixture)
		if err := fixture.db.SetFindingVerification(primary.FindingID, VerificationUnverified, 1, "primary had no quote"); err != nil {
			t.Fatal(err)
		}
		if err := fixture.db.SetFindingVerification(duplicate.FindingID, VerificationVerified, 3, "quote matched the proof body"); err != nil {
			t.Fatal(err)
		}
		review := fixture.pendingReview(t)
		if _, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID); err != nil {
			t.Fatal(err)
		}
		merged, err := fixture.db.GetFinding(primary.FindingID)
		if err != nil || merged == nil {
			t.Fatalf("primary missing: %v", err)
		}
		if merged.VerificationStatus != VerificationVerified || merged.PoELevel != 3 {
			t.Fatalf("merged verification = %s/POE %d, want %s/POE 3", merged.VerificationStatus, merged.PoELevel, VerificationVerified)
		}
		wantNote := "consolidated from finding #" + strconv.FormatInt(duplicate.FindingID, 10)
		if !strings.Contains(merged.VerificationNote, wantNote) || !strings.Contains(merged.VerificationNote, "quote matched the proof body") {
			t.Fatalf("merged note = %q, want it to name the source and keep its reason", merged.VerificationNote)
		}
		// The duplicate stays as an audit row with its own proof intact.
		dupRow, err := fixture.db.GetFinding(duplicate.FindingID)
		if err != nil || dupRow == nil {
			t.Fatalf("duplicate missing: %v", err)
		}
		if dupRow.VerificationStatus != VerificationVerified || dupRow.PoELevel != 3 || dupRow.Status != FindingDuplicate {
			t.Fatalf("duplicate audit row changed: %+v", dupRow)
		}
	})

	t.Run("verified primary is never downgraded", func(t *testing.T) {
		fixture := newDuplicateFixture(t)
		primary, duplicate := recordNearDuplicatePair(t, fixture)
		if err := fixture.db.SetFindingVerification(primary.FindingID, VerificationVerified, 4, "primary proof"); err != nil {
			t.Fatal(err)
		}
		if err := fixture.db.SetFindingVerification(duplicate.FindingID, VerificationNotAssessed, 2, ""); err != nil {
			t.Fatal(err)
		}
		review := fixture.pendingReview(t)
		if _, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID); err != nil {
			t.Fatal(err)
		}
		merged, err := fixture.db.GetFinding(primary.FindingID)
		if err != nil || merged == nil {
			t.Fatalf("primary missing: %v", err)
		}
		if merged.VerificationStatus != VerificationVerified || merged.PoELevel != 4 || merged.VerificationNote != "primary proof" {
			t.Fatalf("verified primary changed: status=%s poe=%d note=%q", merged.VerificationStatus, merged.PoELevel, merged.VerificationNote)
		}
	})

	t.Run("two unverified rows stay unverified", func(t *testing.T) {
		fixture := newDuplicateFixture(t)
		primary, duplicate := recordNearDuplicatePair(t, fixture)
		if err := fixture.db.SetFindingVerification(primary.FindingID, VerificationNotAssessed, 1, ""); err != nil {
			t.Fatal(err)
		}
		if err := fixture.db.SetFindingVerification(duplicate.FindingID, VerificationBlocked, 2, "target kept timing out"); err != nil {
			t.Fatal(err)
		}
		review := fixture.pendingReview(t)
		if _, err := fixture.db.ConsolidateFindingDuplicate(context.Background(), review.ID); err != nil {
			t.Fatal(err)
		}
		merged, err := fixture.db.GetFinding(primary.FindingID)
		if err != nil || merged == nil {
			t.Fatalf("primary missing: %v", err)
		}
		if merged.VerificationStatus != VerificationNotAssessed || merged.PoELevel != 2 {
			t.Fatalf("unverified merge = %s/POE %d, want %s/POE 2", merged.VerificationStatus, merged.PoELevel, VerificationNotAssessed)
		}
	})
}

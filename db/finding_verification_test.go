package db

import (
	"strconv"
	"testing"
)

// TestFindingVerificationRoundTrip covers SetFindingVerification validation and
// every read path: list page, export, GetFinding and the per-task meta lookup
// must all carry the same three fields, or one view silently asserts an
// unqualified claim.
func TestFindingVerificationRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	tk, err := d.CreateTask("finding verification", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	verified, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "high", Summary: "verified one", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	unverified, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "IDOR", Severity: "low", Summary: "unverified one", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}

	// New rows are honestly unverified, POE 0, no note.
	for _, id := range []int64{verified.FindingID, unverified.FindingID} {
		f, err := d.GetFinding(id)
		if err != nil || f == nil {
			t.Fatalf("GetFinding(%d): %v %v", id, f, err)
		}
		if f.VerificationStatus != VerificationUnverified || f.PoELevel != 0 || f.VerificationNote != "" {
			t.Fatalf("new row %d: status=%q poe=%d note=%q", id, f.VerificationStatus, f.PoELevel, f.VerificationNote)
		}
	}

	if err := d.SetFindingVerification(verified.FindingID, VerificationVerified, 3, "quote matched"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(verified.FindingID, "bogus", 3, ""); err == nil {
		t.Fatal("unknown verification status accepted")
	}
	if err := d.SetFindingVerification(verified.FindingID, VerificationVerified, 9, ""); err == nil {
		t.Fatal("out-of-range POE accepted")
	}
	if err := d.SetFindingVerification(1<<62, VerificationVerified, 3, ""); err != ErrFindingNotFound {
		t.Fatalf("missing finding: %v", err)
	}

	check := func(src string, f *DBFinding) {
		t.Helper()
		switch f.ID {
		case verified.FindingID:
			if f.VerificationStatus != VerificationVerified || f.PoELevel != 3 || f.VerificationNote != "quote matched" {
				t.Fatalf("%s verified row: status=%q poe=%d note=%q", src, f.VerificationStatus, f.PoELevel, f.VerificationNote)
			}
		case unverified.FindingID:
			if f.VerificationStatus != VerificationUnverified {
				t.Fatalf("%s unverified row: status=%q", src, f.VerificationStatus)
			}
		}
	}

	filter := FindingFilter{TaskID: strconv.FormatInt(tk.ID, 10), VerificationStatus: VerificationVerified}
	page, total, err := d.ListFindingsPage(filter, 1, 50)
	if err != nil || total != 1 || len(page) != 1 || page[0].ID != verified.FindingID {
		t.Fatalf("verified filter page: total=%d n=%d err=%v", total, len(page), err)
	}
	for _, f := range page {
		check("ListFindingsPage", f)
	}
	exported, err := d.ListFindingsForExport(filter, nil)
	if err != nil || len(exported) != 1 || exported[0].ID != verified.FindingID {
		t.Fatalf("verified filter export: n=%d err=%v", len(exported), err)
	}
	for _, f := range exported {
		check("ListFindingsForExport", f)
	}
	meta, err := d.FindingMetaByNodeID(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := meta[verified.NodeID]; !ok || m.VerificationStatus != VerificationVerified || m.PoELevel != 3 || m.VerificationNote != "quote matched" {
		t.Fatalf("meta lost verification fields: %+v", meta[verified.NodeID])
	}
}

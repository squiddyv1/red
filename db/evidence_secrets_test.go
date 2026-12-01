package db

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const (
	evCookie = "session=ev-cookie-secret"
	evBearer = "Bearer ev-auth-secret"
)

// evidenceFixture records a finding. With legacy=false the snapshot goes through
// the normal insert path; with legacy=true it is written in clear by raw SQL.
func evidenceFixture(t *testing.T, d *DB, tag string, legacy bool) (taskID, findingID int64, s TrafficEvidenceSnapshot) {
	t.Helper()
	task, err := d.CreateTask("evidence heads at rest "+tag, "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	s = TrafficEvidenceSnapshot{SourceTrafficID: "t-sec-ev-" + tag, CapturedAt: 1, URL: "http://ev.example/" + tag, Method: "GET", Status: 200,
		ReqHead:  "GET /" + tag + " HTTP/1.1\nCookie: " + evCookie + "\nAuthorization: " + evBearer + "\n",
		RespHead: "HTTP/1.1 200 OK\nSet-Cookie: " + evCookie + "\n", ReqHash: "rh-" + tag, RespHash: "ph-" + tag}
	s.ID = TrafficSnapshotID(s)
	t.Cleanup(func() {
		d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_, _ = d.DeleteTaskCascade(task.ID, false, true) // findings and their bindings too
		if _, err := d.Exec(`DELETE FROM traffic_evidence_snapshots WHERE id=$1`, s.ID); err != nil {
			t.Errorf("cleanup snapshot: %v", err)
		}
	})
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "evidence " + tag, Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if legacy {
		_, err = d.Exec(`INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES($1,$2,1,$3,'GET',200,$4,$5,$6,$7,0,0)`, s.ID, s.SourceTrafficID, s.URL, s.ReqHead, s.RespHead, s.ReqHash, s.RespHash)
		if err == nil {
			_, err = d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,position) VALUES($1,$2,0)`, f.FindingID, s.ID)
		}
	} else {
		err = d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
			return AddFindingTrafficTx(tx, f.FindingID, []PreparedTrafficEvidence{{Ref: TrafficRef{TrafficID: s.SourceTrafficID, Role: "proof"}, Snapshot: s}})
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	return task.ID, f.FindingID, s
}

// rawHeads reads the stored heads; both must be sealed and hide the secrets.
func rawHeads(t *testing.T, d *DB, id string) (req, resp string) {
	t.Helper()
	if err := d.QueryRow(`SELECT req_head,resp_head FROM traffic_evidence_snapshots WHERE id=$1`, id).Scan(&req, &resp); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{req, resp} {
		if !isEncrypted(v) || strings.Contains(v, evCookie) || strings.Contains(v, evBearer) {
			t.Fatalf("head stored in clear: %q", v)
		}
	}
	return req, resp
}

// assertClearHeads checks the application read and that the stored value is
// sealed exactly once.
func assertClearHeads(t *testing.T, d *DB, findingID int64, want TrafficEvidenceSnapshot) {
	t.Helper()
	got, err := d.GetFindingTraffic(t.Context(), findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Bindings) != 1 || got.Bindings[0].Snapshot.ReqHead != want.ReqHead || got.Bindings[0].Snapshot.RespHead != want.RespHead || got.Bindings[0].SnapshotID != want.ID {
		t.Fatalf("read back: %+v", got.Bindings)
	}
	req, resp := rawHeads(t, d, want.ID)
	box := activeSecretBox.Load()
	if p, err := box.decrypt(colEvReqHead.aad(), req); err != nil || p != want.ReqHead {
		t.Fatalf("req_head not sealed once: %q %v", p, err)
	}
	if p, err := box.decrypt(colEvRespHead.aad(), resp); err != nil || p != want.RespHead {
		t.Fatalf("resp_head not sealed once: %q %v", p, err)
	}
}

func TestEvidenceHeadsSealedAtInsert(t *testing.T) {
	d := openSecretsTestDB(t)
	t.Cleanup(func() { d.Close() })
	_, fid, s := evidenceFixture(t, d, "insert", false)
	assertClearHeads(t, d, fid, s)
	var url, method string
	if err := d.QueryRow(`SELECT url,method FROM traffic_evidence_snapshots WHERE id=$1`, s.ID).Scan(&url, &method); err != nil || url != s.URL || method != "GET" {
		t.Fatalf("metadata must stay in clear: %q %q %v", url, method, err)
	}
}

func TestEvidenceHeadsBackfillAndKeyChecks(t *testing.T) {
	d := openSecretsTestDB(t)
	t.Cleanup(func() { d.Close() })
	_, fid, s := evidenceFixture(t, d, "legacy", true)
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	assertClearHeads(t, d, fid, s)
	req, resp := rawHeads(t, d, s.ID)
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if req2, resp2 := rawHeads(t, d, s.ID); req2 != req || resp2 != resp {
		t.Fatal("second backfill must leave the sealed heads untouched")
	}

	// A foreign ciphertext fails the key check, naming the column.
	other, _ := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	foreign, _ := other.encrypt(colEvRespHead.aad(), "HTTP/1.1 200 OK\n")
	if _, err := d.Exec(`UPDATE traffic_evidence_snapshots SET resp_head=$2 WHERE id=$1`, s.ID, foreign); err != nil {
		t.Fatal(err)
	}
	if err := d.InitSecrets(t.TempDir()); err == nil || !strings.Contains(err.Error(), "traffic_evidence_snapshots.resp_head") {
		t.Fatalf("want a key-check failure on the resp_head column, got %v", err)
	}
}

// An archive keeps the heads as stored; the restore opens them for the ID check
// and the insert seals them once.
func TestEvidenceArchiveHeadsRoundTrip(t *testing.T) {
	d := openSecretsTestDB(t)
	t.Cleanup(func() { d.Close() })
	_, _, s := evidenceFixture(t, d, "archive", false)

	// Exactly what task_archives.go captures: SELECT s.*, aggregated to JSON.
	var raw json.RawMessage
	if err := d.QueryRow(`SELECT jsonb_agg(to_jsonb(s)) FROM traffic_evidence_snapshots s WHERE s.id=$1`, s.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), secretPrefix) {
		t.Fatalf("the archive must keep the heads as stored: %s", raw)
	}
	snapshot := &TaskArchiveSnapshot{FormatVersion: 3, Tables: map[string]json.RawMessage{"traffic_evidence_snapshots": raw}}
	out, err := ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].ReqHead != s.ReqHead || out[0].RespHead != s.RespHead {
		t.Fatalf("archived heads not opened: %+v", out)
	}
	if out[0].ID != s.ID {
		t.Fatalf("archived id %q, want %q", out[0].ID, s.ID)
	}
}

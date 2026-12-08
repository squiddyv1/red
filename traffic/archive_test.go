package traffic

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTrafficArchiveRoundTripAndCurrentRowWins(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const (
		id   = "archive-exchange-1"
		host = "archive.example"
	)
	requestHead := "POST /v1/test HTTP/1.1\nHost: archive.example"
	responseHead := "HTTP/1.1 200 OK\nContent-Type: application/json"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "POST", "/v1/test", "https://archive.example/v1/test", 200,
		"application/json", 7, 11, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, requestHead, []byte("payload"), responseHead, []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}

	archiveDir := filepath.Join(t.TempDir(), "traffic")
	count, err := tr.ExportHosts([]string{host, host}, archiveDir)
	if err != nil || count != 1 {
		t.Fatalf("ExportHosts count=%d err=%v", count, err)
	}
	if _, err := os.Stat(filepath.Join(archiveDir, "traffic.json")); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	if stage.Deleted() != 1 {
		t.Fatalf("staged deleted=%d, want 1", stage.Deleted())
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.Get(id); err == nil {
		t.Fatal("deleted exchange remained readable")
	}
	imported, err := tr.ImportArchive(archiveDir)
	if err != nil || imported != 1 {
		t.Fatalf("ImportArchive imported=%d err=%v", imported, err)
	}
	req, resp, err := tr.Get(id)
	if err != nil || !strings.Contains(req, "payload") || !strings.Contains(resp, `{"ok":true}`) {
		t.Fatalf("restored exchange req=%q resp=%q err=%v", req, resp, err)
	}
	if _, err := tr.DB().Exec(`UPDATE exchange_bodies SET resp_body=? WHERE id=?`, []byte(`{"current":true}`), id); err != nil {
		t.Fatal(err)
	}
	imported, err = tr.ImportArchive(archiveDir)
	if err != nil || imported != 0 {
		t.Fatalf("idempotent import imported=%d err=%v", imported, err)
	}
	_, resp, err = tr.Get(id)
	if err != nil || !strings.Contains(resp, `{"current":true}`) || strings.Contains(resp, `{"ok":true}`) {
		t.Fatalf("archive overwrote current exchange resp=%q err=%v", resp, err)
	}
}

func TestRecoverArchiveHostDeleteStageRollsBackBeforePostgresCommit(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const host = "rollback-archive.example"
	insertArchiveRecoveryExchange(t, tr, "rollback-exchange", host)
	legacyDir := filepath.Join(trafficDir, sanitize(host))
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "request.http"), []byte("request"), 0o600); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 17, 42)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) {
		if id != 17 || taskID != 42 {
			t.Fatalf("archive id=%d task=%d, want 17/42", id, taskID)
		}
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "request.http")); err != nil {
		t.Fatalf("legacy traffic tree not restored: %v", err)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil || count != 1 {
		t.Fatalf("exchange count=%d err=%v, want 1", count, err)
	}
}

func TestRecoverArchiveHostDeleteStageCompletesAfterPostgresCommit(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const host = "committed-archive.example"
	insertArchiveRecoveryExchange(t, tr, "committed-exchange", host)
	legacyDir := filepath.Join(trafficDir, sanitize(host))
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 18, 43)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) { return id == 18 && taskID == 43, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("committed legacy traffic tree remains: %v", err)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil || count != 0 {
		t.Fatalf("exchange count=%d err=%v, want 0", count, err)
	}
}

func insertArchiveRecoveryExchange(t *testing.T, tr *Traffic, id, host string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "https://"+host+"/", 200, "text/plain", 0, 0, ""); err != nil {
		t.Fatal(err)
	}
}

func simulateTrafficStageProcessExit(t *testing.T, stage *HostDeleteStage) {
	t.Helper()
	if err := stage.tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	stage.done = true
	stage.traffic.wmu.Unlock()
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Archive v2 carries per-exchange rewrite provenance; v1 restores without it.
func TestTrafficArchiveV2RewriteProvenanceRoundTrip(t *testing.T) {
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	const host = "v2-provenance.example"
	insertEx := func(id string, ts int64, urlPath string) {
		t.Helper()
		if _, err := src.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, ts, host, "GET", urlPath, "https://"+host+urlPath, 200, "text/plain", 0, 2, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := src.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, "GET "+urlPath+" HTTP/1.1\nHost: "+host, []byte{}, "HTTP/1.1 200 OK", []byte("ok")); err != nil {
			t.Fatal(err)
		}
	}

	insertEx("ex-rewritten", 10, "/rewritten")
	for seq, row := range []struct {
		phase   string
		ruleID  any
		outcome string
	}{
		{"request", 7, "applied"},
		{"request", 99, "skipped"},
		{"response", 2, "applied"},
		{"response", 7, "applied"},
		{"response", 88, "error"},
	} {
		if _, err := src.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,rule_snapshot,outcome,reason)
VALUES(?,?,?,?,?,?,?)`, "ex-rewritten", seq, row.phase, row.ruleID, `{"id":1}`, row.outcome, ""); err != nil {
			t.Fatal(err)
		}
	}
	insertEx("ex-rewritten-null-rule", 20, "/rewritten-null")
	if _, err := src.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES('ex-rewritten-null-rule',0,'request',NULL,'applied','')`); err != nil {
		t.Fatal(err)
	}
	insertEx("ex-skipped-only", 30, "/skipped")
	if _, err := src.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES('ex-skipped-only',0,'request',5,'skipped','not rewritten: binary'),('ex-skipped-only',1,'response',6,'error','boom')`); err != nil {
		t.Fatal(err)
	}
	insertEx("ex-plain", 40, "/plain")

	export1Dir := filepath.Join(t.TempDir(), "export1")
	count, err := src.ExportHosts([]string{host}, export1Dir)
	if err != nil || count != 4 {
		t.Fatalf("ExportHosts = (%d, %v), want (4, nil)", count, err)
	}
	raw1, err := os.ReadFile(filepath.Join(export1Dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snap ArchiveSnapshot
	if err := json.Unmarshal(raw1, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Version != 2 || len(snap.Exchanges) != 4 {
		t.Fatalf("archive version %d with %d exchanges", snap.Version, len(snap.Exchanges))
	}
	if !snap.Exchanges[0].Rewritten || !slices.Equal(snap.Exchanges[0].RewriteRuleIDs, []int64{2, 7}) {
		t.Fatalf("ex-rewritten exported = (%v, %v), want (true, [2 7])", snap.Exchanges[0].Rewritten, snap.Exchanges[0].RewriteRuleIDs)
	}
	if !snap.Exchanges[1].Rewritten || len(snap.Exchanges[1].RewriteRuleIDs) != 0 {
		t.Fatalf("ex-rewritten-null-rule exported = (%v, %v)", snap.Exchanges[1].Rewritten, snap.Exchanges[1].RewriteRuleIDs)
	}
	for _, i := range []int{2, 3} {
		if snap.Exchanges[i].Rewritten || len(snap.Exchanges[i].RewriteRuleIDs) != 0 {
			t.Fatalf("exchange %d exported as rewritten", i)
		}
	}

	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	imported, err := dst.ImportArchive(export1Dir)
	if err != nil || imported != 4 {
		t.Fatalf("ImportArchive = (%d, %v), want (4, nil)", imported, err)
	}
	if rw, ids, err := dst.RewriteInfo("ex-rewritten"); err != nil || !rw || !slices.Equal(ids, []int64{2, 7}) {
		t.Fatalf("dst RewriteInfo(ex-rewritten) = (%v, %v, %v)", rw, ids, err)
	}
	if rw, ids, err := dst.RewriteInfo("ex-rewritten-null-rule"); err != nil || !rw || len(ids) != 0 {
		t.Fatalf("dst RewriteInfo(ex-rewritten-null-rule) = (%v, %v, %v)", rw, ids, err)
	}
	for _, id := range []string{"ex-skipped-only", "ex-plain"} {
		if rw, ids, err := dst.RewriteInfo(id); err != nil || rw || len(ids) != 0 {
			t.Fatalf("dst RewriteInfo(%s) = (%v, %v, %v)", id, rw, ids, err)
		}
	}
	var snapCount int
	if err := dst.DB().QueryRow(`SELECT COUNT(*) FROM exchange_rewrites WHERE exchange_id='ex-rewritten' AND rule_snapshot IS NOT NULL`).Scan(&snapCount); err != nil || snapCount != 0 {
		t.Fatalf("reconstructed rows fabricate a snapshot: count=%d err=%v", snapCount, err)
	}
	var phase, outcome string
	var rid sql.NullInt64
	if err := dst.DB().QueryRow(`SELECT phase, outcome, rule_id FROM exchange_rewrites WHERE exchange_id='ex-rewritten' AND seq=0`).Scan(&phase, &outcome, &rid); err != nil {
		t.Fatal(err)
	}
	if phase != "archived" || outcome != "applied" || !rid.Valid || rid.Int64 != 2 {
		t.Fatalf("reconstructed row 0 = (%q, %q, %+v)", phase, outcome, rid)
	}
	if out := toolText(t, dst, "traffic_get", `{"id":"ex-rewritten"}`); !strings.HasPrefix(out, "=== REWRITTEN === rewrite rules [2 7] ") {
		t.Fatalf("traffic_get(ex-rewritten) = %q", out)
	}
	for _, id := range []string{"ex-plain", "ex-skipped-only"} {
		if out := toolText(t, dst, "traffic_get", `{"id":"`+id+`"}`); strings.Contains(out, "REWRITTEN") {
			t.Fatalf("traffic_get(%s) unexpectedly has REWRITTEN", id)
		}
	}

	export2Dir := filepath.Join(t.TempDir(), "export2")
	if count2, err := dst.ExportHosts([]string{host}, export2Dir); err != nil || count2 != 4 {
		t.Fatalf("re-export ExportHosts = (%d, %v), want (4, nil)", count2, err)
	}
	raw2, err := os.ReadFile(filepath.Join(export2Dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("re-exported traffic.json differs:\nfirst:  %s\nsecond: %s", raw1, raw2)
	}
	if importedAgain, err := src.ImportArchive(export1Dir); err != nil || importedAgain != 0 {
		t.Fatalf("ImportArchive over hot store = (%d, %v), want (0, nil)", importedAgain, err)
	}
	var liveTraceRows int
	if err := src.DB().QueryRow(`SELECT COUNT(*) FROM exchange_rewrites WHERE exchange_id='ex-rewritten'`).Scan(&liveTraceRows); err != nil || liveTraceRows != 5 {
		t.Fatalf("hot store live trace rows = %d err=%v, want 5", liveTraceRows, err)
	}
}

func TestTrafficArchiveV1FixtureImportsWithoutRewritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "traffic")
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	v1JSON := `{
		"version": 1,
		"exchanges": [
			{"id":"v1-plain","ts":100,"host":"legacy.example","method":"GET","url_template":"/legacy","url":"https://legacy.example/legacy","status":200,"content_type":"text/plain","req_len":0,"resp_len":2,"req_head":"GET /legacy HTTP/1.1\nHost: legacy.example","resp_head":"HTTP/1.1 200 OK","resp_body":"b2s="},
			{"id":"v1-ignored-fields","ts":101,"host":"legacy.example","method":"GET","url_template":"/legacy2","url":"https://legacy.example/legacy2","status":200,"content_type":"text/plain","req_len":0,"resp_len":2,"req_head":"GET /legacy2 HTTP/1.1\nHost: legacy.example","resp_head":"HTTP/1.1 200 OK","resp_body":"b2s=","rewritten":true,"rewrite_rule_ids":[3,9]}
		],
		"blobs": []
	}`
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(v1JSON), 0o600); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	imported, err := tr.ImportArchive(dir)
	if err != nil || imported != 2 {
		t.Fatalf("ImportArchive(v1) = (%d, %v), want (2, nil)", imported, err)
	}
	for _, id := range []string{"v1-plain", "v1-ignored-fields"} {
		if rw, ids, err := tr.RewriteInfo(id); err != nil || rw || len(ids) != 0 {
			t.Fatalf("v1 RewriteInfo(%s) = (%v, %v, %v)", id, rw, ids, err)
		}
		if out := toolText(t, tr, "traffic_get", `{"id":"`+id+`"}`); strings.Contains(out, "REWRITTEN") {
			t.Fatalf("v1 traffic_get(%s) unexpectedly has REWRITTEN", id)
		}
	}
	rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("Page after v1 import = (%d, %d, %v)", len(rows), total, err)
	}
	for _, r := range rows {
		if r.Rewritten {
			t.Fatalf("v1 row %s marked rewritten", r.ID)
		}
	}
}

func TestTrafficArchiveUnknownVersionRefused(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	for _, ver := range []int{-1, 0, 3, 99} {
		dir := filepath.Join(t.TempDir(), "traffic")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		payload := mustJSON(t, ArchiveSnapshot{Version: ver})
		if err := os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.ImportArchive(dir); err == nil || !strings.Contains(err.Error(), "unsupported traffic archive version") {
			t.Fatalf("ImportArchive(version=%d) err = %v", ver, err)
		}
	}
}

// TestExportHostsOrderBodiesAndRewrite pins the archive export's observable
// output while the per-exchange body lookup becomes one batched query: order
// (ts, id), inline and spilled bodies, legacy-tree rows and rewrite provenance
// all have to come back exactly as before.
func TestExportHostsOrderBodiesAndRewrite(t *testing.T) {
	tr, dir := openTraffic(t)
	const host = "archive-order.example"
	insertEx := func(id string, ts int64, legacyPath string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, ts, host, "GET", "/p", "http://"+host+"/p", 200, "application/json", 0, 0, legacyPath); err != nil {
			t.Fatal(err)
		}
	}
	insertBody := func(id string, reqBody, respBody []byte, respBlob string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, id, "GET /p HTTP/1.1\nHost: "+host+"\n", reqBody, nil, "HTTP/1.1 200 OK\n", respBody, nullIfEmpty(respBlob)); err != nil {
			t.Fatal(err)
		}
	}

	insertEx("arch-b", 2, "")
	insertBody("arch-b", []byte("req-b"), []byte("resp-b"), "")
	insertEx("arch-a", 2, "")
	insertBody("arch-a", []byte("req-a"), []byte("resp-a"), "")
	for seq, row := range []struct {
		ruleID  int64
		outcome string
	}{{7, "applied"}, {3, "applied"}, {9, "skipped"}} {
		if _, err := tr.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,?,'request',?,?,'')`, "arch-a", seq, row.ruleID, row.outcome); err != nil {
			t.Fatal(err)
		}
	}
	bigResp := bytes.Repeat([]byte("Q"), maxInlineBody+16)
	sum := sha256.Sum256(bigResp)
	hash := hex.EncodeToString(sum[:])
	blobFile := filepath.Join(dir, "_blobs", "sha256", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(blobFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobFile, bigResp, 0o600); err != nil {
		t.Fatal(err)
	}
	insertEx("arch-spill", 3, "")
	insertBody("arch-spill", nil, []byte("preview"), hash)
	insertEx("arch-old", 1, filepath.Join(host, "GET", "arch-old"))
	legacyDir := filepath.Join(dir, host, "GET", "arch-old")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyReq := "GET /old HTTP/1.1\nHost: " + host + "\n\nlegacy-req"
	if err := os.WriteFile(filepath.Join(legacyDir, "request.http"), []byte(legacyReq), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "response.http"), []byte("HTTP/1.1 200 OK\n\nlegacy-resp"), 0o644); err != nil {
		t.Fatal(err)
	}

	out := t.TempDir()
	if n, err := tr.ExportHosts([]string{host}, out); err != nil || n != 4 {
		t.Fatalf("ExportHosts = (%d, %v), want (4, nil)", n, err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snap ArchiveSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Version != archiveVersionV2 {
		t.Fatalf("snapshot version = %d, want %d", snap.Version, archiveVersionV2)
	}
	ids := make([]string, len(snap.Exchanges))
	for i, ex := range snap.Exchanges {
		ids[i] = ex.ID
	}
	wantIDs := []string{"arch-old", "arch-a", "arch-b", "arch-spill"}
	if !slices.Equal(ids, wantIDs) {
		t.Fatalf("archive order = %v, want %v", ids, wantIDs)
	}
	if got := snap.Exchanges[0].ReqHead; got != legacyReq {
		t.Fatalf("legacy request head = %q, want the whole legacy file %q", got, legacyReq)
	}
	if got := snap.Exchanges[1]; string(got.ReqBody) != "req-a" || string(got.RespBody) != "resp-a" {
		t.Fatalf("inline bodies = %q / %q", got.ReqBody, got.RespBody)
	}
	if ex := snap.Exchanges[1]; !ex.Rewritten || !slices.Equal(ex.RewriteRuleIDs, []int64{3, 7}) {
		t.Fatalf("rewrite provenance = %+v, want rewritten with rules [3 7]", ex)
	}
	if ex := snap.Exchanges[2]; ex.Rewritten || len(ex.RewriteRuleIDs) != 0 {
		t.Fatalf("unrewritten exchange carries provenance: %+v", ex)
	}
	if ex := snap.Exchanges[3]; ex.RespBlob != hash || string(ex.RespBody) != "preview" {
		t.Fatalf("spilled exchange = blob %q body %q, want the inline preview and the blob hash", ex.RespBlob, ex.RespBody)
	}
	if !slices.Contains(snap.Blobs, hash) {
		t.Fatalf("snapshot blobs = %v, want %q", snap.Blobs, hash)
	}
	copied, err := os.ReadFile(filepath.Join(out, "blobs", hash+".bin"))
	if err != nil || !bytes.Equal(copied, bigResp) {
		t.Fatalf("copied blob = %d bytes, err %v", len(copied), err)
	}
}

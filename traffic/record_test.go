package traffic

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// TestRecordProxyPathStoresCompleteExchange drives the proxy capture path
// (record, via the synthetic flows the rest of this file's tests use) and reads
// the result back through the public APIs. It pins the exact storage layout of
// record(): every column Page exposes, the request/response bytes Get rebuilds,
// the blob spill for bodies over maxInlineBody, binary tagging, and the
// "<unix-seconds>-<4-digit-sequence>" id format.
func TestRecordProxyPathStoresCompleteExchange(t *testing.T) {
	tr, dir := openTraffic(t)

	smallReq := []byte(`{"user":"admin","password":"P@ssw0rd"}`)
	smallResp := []byte(`{"token":"abc123","note":"internal test account"}`)
	largeResp := []byte(strings.Repeat("-- MySQL dump\n", maxInlineBody/14+2000) + "TAIL_MARKER_SECRET")
	pngResp := append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00},
		append(bytes.Repeat([]byte{0x00, 0x01, 0x02, 0x03}, maxInlineBody/4), []byte("SECRETINIMAGE")...)...)

	status := func(code int) flowOpt {
		return func(f *mproxy.Flow) { f.Response.StatusCode = code }
	}

	type want struct {
		host, method, path, contentType string
		status                          int
		reqBody, respBody               []byte
	}
	cases := []want{
		{
			host: "api.example.com", method: "POST", path: "/v1/login",
			contentType: "application/json", status: 200,
			reqBody: smallReq, respBody: smallResp,
		},
		{
			host: "dump.example.com", method: "GET", path: "/backup.sql",
			contentType: "application/sql", status: 200,
			respBody: largeResp,
		},
		{
			host: "cdn.example.com", method: "GET", path: "/logo.png",
			contentType: "image/png", status: 404,
			respBody: pngResp,
		},
	}

	// expectedID matches "<unix seconds>-<sequence % 10000>".
	expectedID := regexp.MustCompile(`^\d+-\d{4}$`)

	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			tr.record(newFlow(c.host, c.method, c.path, c.reqBody, c.respBody,
				withRespType(c.contentType), status(c.status)))

			rows, total, err := tr.Page(PageQuery{Host: c.host, RespMin: -1, RespMax: -1}, 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			if total != 1 || len(rows) != 1 {
				t.Fatalf("Page(Host=%q) = %d rows (total %d), want 1", c.host, len(rows), total)
			}
			row := rows[0]

			if !expectedID.MatchString(row.ID) {
				t.Fatalf("id = %q, want <unix>-<4 digits>", row.ID)
			}
			idTS, err := strconv.ParseInt(strings.SplitN(row.ID, "-", 2)[0], 10, 64)
			if err != nil {
				t.Fatalf("id %q has no numeric timestamp prefix: %v", row.ID, err)
			}
			if row.TS != idTS || row.TS <= 0 {
				t.Fatalf("ts = %d, want the id timestamp %d", row.TS, idTS)
			}
			if row.Host != c.host || row.Method != c.method || row.URLTemplate != c.path {
				t.Fatalf("meta = host %q method %q template %q, want %q %q %q",
					row.Host, row.Method, row.URLTemplate, c.host, c.method, c.path)
			}
			if wantURL := "http://" + c.host + c.path; row.URL != wantURL {
				t.Fatalf("url = %q, want %q", row.URL, wantURL)
			}
			if row.Status != c.status {
				t.Fatalf("status = %d, want %d", row.Status, c.status)
			}
			if row.ContentType != c.contentType {
				t.Fatalf("content_type = %q, want %q", row.ContentType, c.contentType)
			}
			if row.RespLen != len(c.respBody) {
				t.Fatalf("resp_len = %d, want %d", row.RespLen, len(c.respBody))
			}
			if row.Path != "" {
				t.Fatalf("path = %q, want empty (db-resident bodies)", row.Path)
			}

			req, resp, err := tr.Get(row.ID)
			if err != nil {
				t.Fatalf("Get(%q): %v", row.ID, err)
			}
			if !strings.HasPrefix(req, c.method+" "+c.path+" HTTP/1.1\n") {
				t.Fatalf("raw request has no request line:\n%s", clip(req, 300))
			}
			if !strings.Contains(req, "Host: "+c.host+"\n") {
				t.Fatalf("raw request missing restored Host header:\n%s", clip(req, 300))
			}
			if !strings.HasPrefix(resp, "HTTP "+strconv.Itoa(c.status)+"\n") {
				t.Fatalf("raw response has no status line:\n%s", clip(resp, 300))
			}
			if !strings.Contains(resp, "Content-Type: "+c.contentType+"\n") {
				t.Fatalf("raw response missing content type:\n%s", clip(resp, 300))
			}
			if len(c.reqBody) > 0 && !strings.Contains(req, string(c.reqBody)) {
				t.Fatalf("raw request missing body %q:\n%s", clip(string(c.reqBody), 100), clip(req, 300))
			}

			// req_len is stored but not surfaced by Page; read it directly so the
			// whole row is covered.
			var reqLen int
			if err := tr.DB().QueryRow(`SELECT req_len FROM exchanges WHERE id=?`, row.ID).Scan(&reqLen); err != nil {
				t.Fatal(err)
			}
			if reqLen != len(c.reqBody) {
				t.Fatalf("req_len = %d, want %d", reqLen, len(c.reqBody))
			}

			if len(c.respBody) <= maxInlineBody {
				if !strings.Contains(resp, string(c.respBody)) {
					t.Fatalf("inline response missing body %q:\n%s", clip(string(c.respBody), 100), clip(resp, 300))
				}
				return
			}

			// Spilled body: inline holds a preview plus a pointer, the bytes live in
			// the content-addressed store, and Get flags the truncation.
			var hash string
			if err := tr.DB().QueryRow(`SELECT resp_blob FROM exchange_bodies WHERE id=?`, row.ID).Scan(&hash); err != nil {
				t.Fatalf("resp_blob for %q: %v", row.ID, err)
			}
			if len(hash) != 64 {
				t.Fatalf("resp_blob = %q, want a 64-char sha256", hash)
			}
			blob := filepath.Join(dir, "_blobs", "sha256", hash[:2], hash+".bin")
			if st, err := os.Stat(blob); err != nil || st.Size() != int64(len(c.respBody)) {
				t.Fatalf("blob %s = (%v, %v), want %d bytes", blob, st, err, len(c.respBody))
			}
			if !strings.Contains(resp, "@blob sha256:"+hash) || !strings.Contains(resp, "len="+strconv.Itoa(len(c.respBody))) {
				t.Fatalf("response missing blob pointer for len=%d:\n%s", len(c.respBody), clip(resp, 300))
			}
			if len(resp) > blobPreview*2 {
				t.Fatalf("inline response %d bytes, far beyond the preview cap", len(resp))
			}
			if strings.Contains(resp, "TAIL_MARKER_SECRET") {
				t.Fatal("preview must not contain content past blobPreview")
			}
			if c.contentType == "image/png" && !strings.Contains(resp, "[binary image/png,") {
				t.Fatalf("binary preview missing type tag:\n%s", clip(resp, 300))
			}
		})
	}

	// The spilled text body is fully searchable although only its preview is
	// inline; the spilled binary body contributes nothing to the index.
	if tr.fts {
		if _, total, err := tr.Page(PageQuery{Body: "TAIL_MARKER_SECRET", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 1 {
			t.Fatalf("search for spilled marker total=%d err=%v, want 1", total, err)
		}
		if _, total, err := tr.Page(PageQuery{Body: "SECRETINIMAGE", RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 0 {
			t.Fatalf("binary body must not be indexed, total=%d err=%v", total, err)
		}
	}
	if n, err := tr.Count(); err != nil || n != len(cases) {
		t.Fatalf("Count = %d (err %v), want %d", n, err, len(cases))
	}
}

// TestRecordAcknowledgedRowsSurviveReopen pins the durability contract of the
// capture writer: when record returns, its exchange is committed — no
// write-behind queue that acks first. Every concurrently recorded row must be
// there when the store is reopened from disk.
func TestRecordAcknowledgedRowsSurviveReopen(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const n = 64
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			tr.record(newFlow("durable.example.com", "GET", fmt.Sprintf("/item/%d", i),
				nil, fmt.Appendf(nil, `{"row":%d}`, i)))
		})
	}
	wg.Wait()
	// Visible to an independent connection the moment record returns.
	var before int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != n {
		t.Fatalf("after record returned, exchanges=%d, want %d", before, n)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var exchanges, bodies int
	if err := reopened.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&exchanges); err != nil {
		t.Fatal(err)
	}
	if err := reopened.DB().QueryRow(`SELECT COUNT(*) FROM exchange_bodies`).Scan(&bodies); err != nil {
		t.Fatal(err)
	}
	if exchanges != n || bodies != n {
		t.Fatalf("after reopen exchanges=%d bodies=%d, want %d each", exchanges, bodies, n)
	}
}

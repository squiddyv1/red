package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic/rewrite"
	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// ExternalExchange is one captured request/response pair handed in from
// outside the MITM proxy (currently the browser-extension ingest endpoint).
// Header maps are lowercased-name oriented on the extension side but any
// casing is accepted; bodies are raw text (binary capture is skipped by the
// extension, not handled here).
type ExternalExchange struct {
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Status          int               `json:"status"`
	RequestHeaders  map[string]string `json:"requestHeaders"`
	RequestBody     string            `json:"requestBody"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	ResponseBody    string            `json:"responseBody"`
}

// RecordExternal stores an externally captured exchange through the same
// spill/blob/index path as proxy traffic, so ingested entries are
// indistinguishable from proxy-captured ones on the Traffic page and in
// full-text search.
func (t *Traffic) RecordExternal(e ExternalExchange) error {
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid url %q", e.URL)
	}
	method := strings.ToUpper(strings.TrimSpace(e.Method))
	if method == "" {
		return fmt.Errorf("empty method for %q", e.URL)
	}
	// The heads are rebuilt from these maps as raw HTTP text, so a CR/LF (or
	// NUL) inside a name or value would inject extra evidence lines into the
	// stored request. Reject the same values replay does.
	if !validHeaderName(method) {
		return fmt.Errorf("invalid method %q", e.Method)
	}
	if err := validateExternalHeaders(e.RequestHeaders); err != nil {
		return err
	}
	if err := validateExternalHeaders(e.ResponseHeaders); err != nil {
		return err
	}
	status := e.Status
	if status == 0 {
		status = 200
	}

	host := u.Hostname()
	reqHead := fmt.Sprintf("%s %s %s\n%s", method, u.RequestURI(), "HTTP/1.1", headerLines(toHeaderMap(e.RequestHeaders)))
	respHead := fmt.Sprintf("HTTP %d\n%s", status, headerLines(toHeaderMap(e.ResponseHeaders)))
	respCT := e.ResponseHeaders["content-type"]

	id, ts := t.nextExchangeID()
	w := &exchangeWrite{
		id: id, ts: ts, host: host, method: method,
		urlTemplate: db.TemplatePath(u.EscapedPath()), rawURL: u.String(),
		status: status, contentType: respCT,
		reqLen: len(e.RequestBody), respLen: len(e.ResponseBody),
		reqHead: reqHead, reqBody: []byte(e.RequestBody), reqCT: e.RequestHeaders["content-type"],
		respHead: respHead, respBody: []byte(e.ResponseBody), respCT: respCT,
		done: make(chan struct{}),
	}
	if err := t.commitExchange(w); err != nil {
		log.Printf("[traffic] failed to ingest %s: %v", u.String(), err)
		return err
	}
	return nil
}

// nextExchangeID allocates the next capture id and the wall-clock second stored
// in ts. record() and RecordExternal call it at the same point in their own
// pipelines, so each keeps its current timestamp source. The id scheme is shared
// (its 10k/second collision is tracked separately as B1).
func (t *Traffic) nextExchangeID() (id string, ts int64) {
	n := t.seq.Add(1)
	now := time.Now()
	return fmt.Sprintf("%d-%04d", now.Unix(), n%10000), now.Unix()
}

// exchangeWriteError tags which insertExchange statement failed. Its Error text
// is the usual "stage: cause"; record() unwraps the stage to keep its historical
// "(stage): cause" log wording, while RecordExternal logs the wrapped form.
type exchangeWriteError struct {
	stage string
	err   error
}

func (e *exchangeWriteError) Error() string { return e.stage + ": " + e.err.Error() }
func (e *exchangeWriteError) Unwrap() error { return e.err }

func exchangeWriteErr(stage string, err error) error {
	return &exchangeWriteError{stage: stage, err: err}
}

// maxExchangeIDAttempts bounds the id allocation retry. The id space is 10,000
// sequence numbers per second, so a whole second's worth of collisions is the
// most a capture can usefully retry before it has to fail.
const maxExchangeIDAttempts = 10000

// errExchangeIDConflict marks an "exchanges.id already exists" primary-key
// collision. insertExchange turns it into the next id instead of overwriting.
var errExchangeIDConflict = errors.New("exchange id already exists")

// isConstraintViolation reports whether err is SQLite refusing a write because
// of a constraint. The only constraint the index insert can violate is the
// exchanges id primary key, since every other column accepts NULL.
func isConstraintViolation(err error) bool {
	var sqliteErr *sqlite.Error
	return errors.As(err, &sqliteErr) && sqliteErr.Code()&0xff == sqlite3.SQLITE_CONSTRAINT
}

// insertExchange writes the index row, the body row, blob references and the
// FTS entry of one exchange inside a transaction of its own. The capture paths
// share its transaction and row layout through the group-commit writer; callers
// that already hold the write lock (the stream recorder) call it directly.
func (t *Traffic) insertExchange(id string, ts int64, host, method, urlTemplate, rawURL string, status int, contentType string, reqLen, respLen int, reqHead string, reqB storedBody, respHead string, respB storedBody, extras ...exchangeTrace) error {
	tx, release, err := t.beginWriteTx()
	if err != nil {
		return exchangeWriteErr("beginning transaction", err)
	}
	defer release()
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if err := t.writeExchangeInTx(tx, id, ts, host, method, urlTemplate, rawURL, status, contentType, reqLen, respLen, reqHead, reqB, respHead, respB, extras...); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return exchangeWriteErr("committing", err)
	}
	return nil
}

// beginWriteTx opens a write transaction on a dedicated connection with
// synchronous=NORMAL.
//
// In WAL mode NORMAL means a commit is in the log and survives the process
// dying — the durability a capture promises: once record returns, every later
// reader sees the row and a restart does not lose it — but the commit is not
// fsynced; only a checkpoint forces it to disk. A power loss can therefore drop
// the newest commits, while the per-exchange fsync that used to dominate capture
// latency is gone. synchronous is a connection setting rather than a database
// one and the pool hands out arbitrary connections, so it is applied here; it
// stays on the connection when it returns to the pool, where it only affects
// future writes.
func (t *Traffic) beginWriteTx() (tx *sql.Tx, release func(), err error) {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return nil, nil, err
	}
	release = func() { _ = conn.Close() }
	if _, err := conn.ExecContext(ctx, `PRAGMA synchronous=NORMAL`); err != nil {
		release()
		return nil, nil, err
	}
	tx, err = conn.BeginTx(ctx, nil)
	if err != nil {
		release()
		return nil, nil, err
	}
	return tx, release, nil
}

// writeExchangeInTx writes one exchange through writeExchangeRows inside tx,
// reallocating the id under the next sequence number when it is already taken
// (more than 10,000 captures in one second, or a sequence reused after a
// restart). It neither begins nor commits, so a whole batch of exchanges can
// share one transaction.
func (t *Traffic) writeExchangeInTx(tx *sql.Tx, id string, ts int64, host, method, urlTemplate, rawURL string, status int, contentType string, reqLen, respLen int, reqHead string, reqB storedBody, respHead string, respB storedBody, extras ...exchangeTrace) error {
	for attempt := 0; attempt < maxExchangeIDAttempts; attempt++ {
		err := t.writeExchangeRows(tx, id, ts, host, method, urlTemplate, rawURL, status, contentType, reqLen, respLen, reqHead, reqB, respHead, respB, extras...)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errExchangeIDConflict) {
			return err
		}
		id, ts = t.nextExchangeID()
	}
	return exchangeWriteErr("allocating exchange id",
		fmt.Errorf("no free exchange id after %d attempts", maxExchangeIDAttempts))
}

// exchangeTrace is one exchange's rewrite trace and its spilled values. It is
// optional: no extra means "not rewritten".
type exchangeTrace struct {
	lines []rewrite.TraceLine
	spill []storedBody
}

// writeExchangeRows writes one exchange inside tx: the index row, the body row,
// blob references, the rewrite trace and the full-text entry. A duplicate id is
// reported as errExchangeIDConflict and leaves no row behind.
func (t *Traffic) writeExchangeRows(tx *sql.Tx, id string, ts int64, host, method, urlTemplate, rawURL string, status int, contentType string, reqLen, respLen int, reqHead string, reqB storedBody, respHead string, respB storedBody, extras ...exchangeTrace) error {
	// An id can repeat (seconds plus a rolling counter); the trace of the
	// exchange it replaces must not stay attached to this one.
	if _, err := tx.Exec(`DELETE FROM exchange_rewrites WHERE exchange_id=?`, id); err != nil {
		return exchangeWriteErr("clearing rewrite trace", err)
	}
	res, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
		id, ts, host, method, urlTemplate, rawURL, status, contentType, reqLen, respLen)
	if err != nil {
		if isConstraintViolation(err) {
			return errExchangeIDConflict
		}
		return exchangeWriteErr("writing index", err)
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return exchangeWriteErr("fetching rowid", err)
	}

	if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		return exchangeWriteErr("writing body", err)
	}

	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			return exchangeWriteErr("registering blob reference", err)
		}
	}

	if len(extras) > 0 {
		if err := writeTrace(tx, id, extras[0].lines, extras[0].spill); err != nil {
			return err
		}
	}

	if t.fts {
		idx := strings.Join([]string{rawURL, reqHead, reqB.index, respHead, respB.index}, "\n")
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			return exchangeWriteErr("writing full-text index", err)
		}
	}
	return nil
}

// validHeaderName reports whether s is an RFC 7230 token, the only shape legal
// for a method or a header name.
func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func validateExternalHeaders(h map[string]string) error {
	for k, v := range h {
		if !validHeaderName(k) {
			return fmt.Errorf("invalid header name %q", k)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("header %s contains a line break", k)
		}
	}
	return nil
}

func toHeaderMap(flat map[string]string) map[string][]string {
	m := make(map[string][]string, len(flat))
	for k, v := range flat {
		m[k] = []string{v}
	}
	return m
}

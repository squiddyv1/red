package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic/rewrite"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// sink is the go-mitmproxy addon that records completed exchanges and live
// WebSocket/SSE streams.
type sink struct {
	mproxy.BaseAddon
	t       *Traffic
	streams sync.Map // *mproxy.Flow of a live stream -> *streamState (stream.go)
	bypass  sync.Map // flowKey of a replay flow bypassing rewrite rules -> struct{}
}

// maybePassthrough marks a host to be tunneled transparently on the next
// connection, but only for errors the proxy itself caused — a target that is
// simply down/filtered would fail without us too, and must stay MITM'd+recorded.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	if _, loaded := t.pass.LoadOrStore(host, struct{}{}); !loaded {
		log.Printf("[traffic] MITM with %s failed, falling back to passthrough (this host now connects straight to the target and is no longer recorded, but requests proceed normally): %v", host, err)
	}
}

// proxyCausedErr reports whether err indicates the interception layer (not the
// target) is at fault — HTTP/2 handling, HEAD-with-body, or a protocol violation.
func proxyCausedErr(err error) bool {
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error", "malformed"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// requestView is the request an exchange records: what the client sent, which
// is not the flow's request once a rule rewrote it.
type requestView struct {
	method string
	url    *url.URL // nil when the original request is unavailable and Raw() is nil
	proto  string
	header http.Header
	// rawHost is the client's Host header (Raw().Host), "" when unknown.
	rawHost string
	body    []byte
	// unavailable marks a request rewritten by a rule whose original was not
	// kept: only its method, URL and Host are known.
	unavailable bool
}

// responseView is the response an exchange records: what the target answered.
type responseView struct {
	status int
	header http.Header
	body   []byte
}

func flowRequestView(r *mproxy.Request) requestView {
	v := requestView{method: r.Method, url: r.URL, proto: r.Proto, header: r.Header, body: r.Body}
	if raw := r.Raw(); raw != nil {
		v.rawHost = raw.Host
	}
	return v
}

func flowResponseView(r *mproxy.Response) responseView {
	return responseView{status: r.StatusCode, header: r.Header, body: r.Body}
}

// unavailableMarker stands for the headers and body of a request whose
// original was not kept (see rewrite_flow.go).
const unavailableMarker = "[original request unavailable]\n"

// record persists one exchange captured by the MITM proxy. Body placement,
// index/FTS/commit ordering and the id/ts scheme all come from insertExchange
// and nextExchangeID, the shared storage path RecordExternal uses too.
func (t *Traffic) record(f *mproxy.Flow) {
	t.recordViews(flowRequestView(f.Request), flowResponseView(f.Response), nil)
}

// maxCommitBatch bounds how many exchanges one transaction commits. A burst
// larger than this is split, so one batch cannot hold the write lock (and every
// writer queued behind it) for an unbounded time.
const maxCommitBatch = 512

// exchangeWrite is one exchange handed to the group-commit writer. Bodies stay
// raw until the writer runs: bodies are spilled inside the write lock, so a
// blob never exists on disk without the committed reference that protects it
// from collection.
type exchangeWrite struct {
	id          string
	ts          int64
	host        string
	method      string
	urlTemplate string
	rawURL      string
	status      int
	contentType string
	reqLen      int
	respLen     int
	reqHead     string
	reqBody     []byte
	reqCT       string
	respHead    string
	respBody    []byte
	respCT      string
	lines       []rewrite.TraceLine

	err  error
	done chan struct{}
}

// commitQueue is one store's group-commit queue. A capture appends its exchange
// and waits; whichever capture finds no leader becomes the leader, drains the
// queue into one transaction, and wakes every caller only after it commits. So
// a burst of concurrent captures shares one commit instead of serializing one
// commit each, and no caller is ever acknowledged before its row is durable.
type commitQueue struct {
	mu      sync.Mutex
	pending []*exchangeWrite
	leading bool
}

// commitQueues maps a store to its commit queue. Keeping the queue here rather
// than on Traffic means the writer needs no lifecycle of its own: the leader is
// an ordinary capture goroutine, and an idle queue is dropped from the map.
var commitQueues sync.Map // *Traffic -> *commitQueue

func (t *Traffic) commitQueue() *commitQueue {
	if q, ok := commitQueues.Load(t); ok {
		return q.(*commitQueue)
	}
	q, _ := commitQueues.LoadOrStore(t, &commitQueue{})
	return q.(*commitQueue)
}

// commitExchange queues one exchange for the group-commit writer and returns
// once the transaction containing it has committed.
func (t *Traffic) commitExchange(w *exchangeWrite) error {
	q := t.commitQueue()
	q.mu.Lock()
	q.pending = append(q.pending, w)
	if q.leading {
		q.mu.Unlock()
		<-w.done
		return w.err
	}
	q.leading = true
	q.mu.Unlock()
	t.leadCommits(q)
	return w.err
}

// leadCommits drains a commit queue until it stays empty, one transaction per
// batch. Batches are taken before the write lock is acquired, so captures can
// keep joining the next batch while this one commits.
func (t *Traffic) leadCommits(q *commitQueue) {
	for {
		q.mu.Lock()
		batch := q.pending
		q.pending = nil
		if len(batch) > maxCommitBatch {
			rest := batch[maxCommitBatch:]
			batch = batch[:maxCommitBatch]
			q.pending = append(rest, q.pending...)
		}
		q.mu.Unlock()
		if len(batch) == 0 {
			q.mu.Lock()
			if len(q.pending) == 0 {
				q.leading = false
				commitQueues.CompareAndDelete(t, q)
				q.mu.Unlock()
				return
			}
			q.mu.Unlock()
			continue
		}
		t.wmu.Lock()
		t.writeExchangeBatch(batch)
		t.wmu.Unlock()
		for _, w := range batch {
			close(w.done)
		}
	}
}

// writeExchangeBatch records one batch under the write lock. If a statement
// fails the transaction is rolled back and every exchange is retried on its own,
// so one bad exchange cannot drop the rest of its batch — each exchange's
// outcome stays what it was when every exchange had its own transaction.
func (t *Traffic) writeExchangeBatch(batch []*exchangeWrite) {
	if len(batch) > 1 {
		if err := t.insertExchangeBatch(batch); err == nil {
			return
		}
	}
	for _, w := range batch {
		w.err = t.insertQueuedExchange(w)
	}
}

// insertExchangeBatch writes every exchange of batch in one transaction. It
// reports the first error; nothing is committed in that case.
func (t *Traffic) insertExchangeBatch(batch []*exchangeWrite) error {
	tx, release, err := t.beginWriteTx()
	if err != nil {
		return err
	}
	defer release()
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	for _, w := range batch {
		reqB, respB, extras := t.spillExchange(w)
		if err := t.writeExchangeInTx(tx, w.id, w.ts, w.host, w.method, w.urlTemplate, w.rawURL, w.status, w.contentType,
			w.reqLen, w.respLen, w.reqHead, reqB, w.respHead, respB, extras...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// insertQueuedExchange records one queued exchange in a transaction of its own.
// Callers hold the write lock, which is what orders its blob writes against
// DeleteHost's blob collection.
func (t *Traffic) insertQueuedExchange(w *exchangeWrite) error {
	reqB, respB, extras := t.spillExchange(w)
	return t.insertExchange(w.id, w.ts, w.host, w.method, w.urlTemplate, w.rawURL, w.status, w.contentType,
		w.reqLen, w.respLen, w.reqHead, reqB, w.respHead, respB, extras...)
}

// spillExchange places one queued exchange's bodies and, when it carries a
// rewrite trace, its spilled trace values. Callers hold the write lock.
func (t *Traffic) spillExchange(w *exchangeWrite) (reqB, respB storedBody, extras []exchangeTrace) {
	reqB = t.spill(w.reqBody, w.reqCT)
	respB = t.spill(w.respBody, w.respCT)
	if len(w.lines) > 0 {
		extras = []exchangeTrace{{lines: w.lines, spill: t.spillTrace(w.lines)}}
	}
	return reqB, respB, extras
}

// recordViews writes one exchange from explicit views, with its rewrite trace,
// via the group-commit writer: the exchange row, its bodies, blob references,
// the trace and the full-text index of the views only. A batch is all-or-
// nothing per transaction, so there is never a rewritten exchange without its
// trace. Without trace lines this is exactly what record always wrote.
func (t *Traffic) recordViews(rq requestView, rs responseView, lines []rewrite.TraceLine) {
	var host, tmpl, urlString, uri string
	if rq.url != nil {
		host = rq.url.Hostname()
		tmpl = db.TemplatePath(rq.url.EscapedPath())
		urlString = rq.url.String()
		uri = rq.url.RequestURI()
	}
	ct := rs.header.Get("Content-Type")
	id, ts := t.nextExchangeID()
	w := &exchangeWrite{
		id: id, ts: ts, host: host, method: rq.method,
		urlTemplate: tmpl, rawURL: urlString, status: rs.status, contentType: ct,
		reqLen: len(rq.body), respLen: len(rs.body),
		reqHead: requestHead(rq, uri), reqBody: rq.body, reqCT: rq.header.Get("Content-Type"),
		respHead: fmt.Sprintf("HTTP %d\n%s", rs.status, headerLines(rs.header)), respBody: rs.body, respCT: ct,
		lines: lines, done: make(chan struct{}),
	}
	if err := t.commitExchange(w); err != nil {
		// A rewritten exchange is logged by host, step and rule ids only: its URL
		// and the error text may carry a value a rule wrote.
		rewritten, ruleIDs := appliedRules(lines)
		var stageErr *exchangeWriteError
		errors.As(err, &stageErr)
		switch {
		case rewritten && stageErr != nil:
			log.Printf("[traffic] failed to record a rewritten exchange of %s (%s; rules %v)", host, stageErr.stage, ruleIDs)
		case rewritten:
			log.Printf("[traffic] failed to record a rewritten exchange of %s (rules %v)", host, ruleIDs)
		case stageErr != nil:
			log.Printf("[traffic] failed to record %s (%s): %v", urlString, stageErr.stage, stageErr.err)
		default:
			log.Printf("[traffic] failed to record %s: %v", urlString, err)
		}
	}
}

// appliedRules reports whether a trace rewrote its exchange, with the ids of
// the rules that did, in order of first appearance.
func appliedRules(lines []rewrite.TraceLine) (bool, []int64) {
	rewritten := false
	var ids []int64
	for _, l := range lines {
		if l.Outcome != rewrite.OutcomeApplied {
			continue
		}
		rewritten = true
		if l.RuleID != 0 && !slices.Contains(ids, l.RuleID) {
			ids = append(ids, l.RuleID)
		}
	}
	return rewritten, ids
}

// storedBody is one body after the inline/spill decision: inline is what goes in
// the SQLite column (the whole body, or a preview when spilled), hash names the
// blob when it spilled, and index is the text handed to FTS (empty for binary).
type storedBody struct {
	inline []byte
	hash   string
	index  string
}

// spill decides where one body lives. Small bodies stay inline. Large ones are
// written to the content-addressed store and keep a readable preview inline so a
// reader can identify them without fetching the blob. Either way, text bodies
// are handed to the full-text index in full (up to maxIndexBody) — indexing is
// independent of where the bytes end up.
func (t *Traffic) spill(body []byte, contentType string) storedBody {
	return t.spillAt(body, contentType, maxInlineBody)
}

// spillAt is spill with the inline threshold as a parameter: bodies up to
// maxInline stay inline. Stream messages use a much lower one (maxStreamInline).
func (t *Traffic) spillAt(body []byte, contentType string, maxInline int) storedBody {
	if len(body) == 0 {
		return storedBody{}
	}
	text := !isBinaryBody(contentType, body)
	indexText := func() string {
		if !text {
			return ""
		}
		return string(clipBytes(body, maxIndexBody))
	}
	if len(body) <= maxInline {
		return storedBody{inline: body, index: indexText()}
	}

	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	// One bucket level (256 buckets) is enough to keep any single directory small;
	// the store only ever holds bodies above maxInlineBody, deduplicated by hash.
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		log.Printf("[traffic] failed to create blob directory: %v", err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
	}
	if err := os.Chmod(blobDir, 0o700); err != nil {
		log.Printf("[traffic] failed to restrict blob directory: %v", err)
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	if _, err := os.Stat(blobPath); os.IsNotExist(err) {
		if err := os.WriteFile(blobPath, body, 0o600); err != nil {
			log.Printf("[traffic] failed to write blob %s: %v", h, err)
			return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
		}
	} else if err := os.Chmod(blobPath, 0o600); err != nil {
		log.Printf("[traffic] failed to restrict blob %s: %v", h, err)
	}
	sb := storedBody{hash: h, index: indexText()}
	if text {
		sb.inline = []byte(truncateUTF8(body, blobPreview))
	} else {
		sb.inline = []byte(binaryTag(contentType, body))
	}
	return sb
}

// binaryTypes are content-type prefixes whose bodies are never worth indexing or
// previewing as text. Anything not listed is treated as text (with a NUL-byte
// check as backstop), so unusual-but-searchable types like application/sql or a
// bare text/* are not silently dropped from the index.
var binaryTypes = []string{
	"image/", "audio/", "video/", "font/",
	"application/octet-stream", "application/zip", "application/gzip",
	"application/x-gzip", "application/x-tar", "application/x-7z-compressed",
	"application/x-rar", "application/pdf", "application/x-msdownload",
	"application/vnd.android.package-archive", "application/java-archive",
	"application/wasm", "application/x-shockwave-flash",
}

func isBinaryBody(contentType string, body []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	for _, p := range binaryTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	// Backstop for mislabeled or absent content types: real text does not carry
	// NUL bytes, so a NUL in the head of the body means binary regardless.
	return bytes.IndexByte(clipBytes(body, 512), 0) >= 0
}

// binaryTag describes a spilled binary body in one line, including the leading
// magic bytes so a reader can recognize the format without downloading it.
func binaryTag(contentType string, body []byte) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	magic := hex.EncodeToString(clipBytes(body, 4))
	return fmt.Sprintf("[binary %s, %d bytes, magic=%s]", ct, len(body), magic)
}

func clipBytes(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[:n]
}

// truncateUTF8 cuts b to at most n bytes without splitting a multi-byte rune,
// so a preview never ends in half a CJK character.
func truncateUTF8(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	b = b[:n]
	// A rune is at most 4 bytes, so backing off 3 bytes always finds the boundary
	// (unless the input was already invalid UTF-8, in which case we keep the cut).
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return string(b)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// requestHeaderLines is requestHeaderLinesOf for a flow's request.
func requestHeaderLines(req *mproxy.Request) string {
	v := flowRequestView(req)
	return requestHeaderLinesOf(v.header, req.URL.Host, v.rawHost)
}

// requestHead is the head an exchange records for a request view: request
// line and headers, or only the Host when the original request is unavailable.
func requestHead(rq requestView, target string) string {
	urlHost := ""
	if rq.url != nil {
		urlHost = rq.url.Host
	}
	if rq.unavailable {
		return fmt.Sprintf("%s %s %s\n%s%s", rq.method, target, rq.proto, requestHeaderLinesOf(nil, urlHost, rq.rawHost), unavailableMarker)
	}
	return fmt.Sprintf("%s %s %s\n%s", rq.method, target, rq.proto, requestHeaderLinesOf(rq.header, urlHost, rq.rawHost))
}

// requestHeaderLinesOf restores the HTTP Host header, which net/http stores on
// Request.Host rather than in Header. Keeping it in request.http makes the raw
// capture complete and directly replayable. rawHost is the client's Host
// header (Raw().Host); urlHost stands in when it is empty.
func requestHeaderLinesOf(header http.Header, urlHost, rawHost string) string {
	headers := header.Clone()
	headers.Del("Host")
	host := urlHost
	if strings.TrimSpace(rawHost) != "" {
		host = rawHost
	}
	var b strings.Builder
	if host = strings.TrimSpace(host); host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString(headerLines(headers))
	return b.String()
}

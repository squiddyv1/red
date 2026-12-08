package traffic

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// ArchiveSnapshot is the portable traffic subset embedded in one task archive.
// Large content-addressed bodies are copied alongside this manifest rather than
// base64-encoded, preserving deduplication and allowing the tar writer to stream.
const (
	archiveVersionV1 = 1
	archiveVersionV2 = 2
)

type ArchiveSnapshot struct {
	Version   int               `json:"version"`
	Exchanges []ArchiveExchange `json:"exchanges"`
	Blobs     []string          `json:"blobs"`
}

type ArchiveExchange struct {
	ID             string  `json:"id"`
	TS             int64   `json:"ts"`
	Host           string  `json:"host"`
	Method         string  `json:"method"`
	URLTemplate    string  `json:"url_template"`
	URL            string  `json:"url"`
	Status         int     `json:"status"`
	ContentType    string  `json:"content_type"`
	ReqLen         int     `json:"req_len"`
	RespLen        int     `json:"resp_len"`
	ReqHead        string  `json:"req_head"`
	ReqBody        []byte  `json:"req_body,omitempty"`
	ReqBlob        string  `json:"req_blob,omitempty"`
	RespHead       string  `json:"resp_head"`
	RespBody       []byte  `json:"resp_body,omitempty"`
	RespBlob       string  `json:"resp_blob,omitempty"`
	Rewritten      bool    `json:"rewritten,omitempty"`
	RewriteRuleIDs []int64 `json:"rewrite_rule_ids,omitempty"`
}

// ExportHosts writes an exact-host snapshot to dir. It holds the traffic writer
// lock while reading SQLite and blobs, so each body and its index row come from
// one consistent point in time.
func (t *Traffic) ExportHosts(hosts []string, dir string) (int64, error) {
	if t == nil || len(hosts) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return 0, err
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	unique := uniqueArchiveHosts(hosts)
	placeholders := make([]string, len(unique))
	args := make([]any, len(unique))
	for i, host := range unique {
		placeholders[i] = "?"
		args[i] = host
	}
	rows, err := t.db.Query(`SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path
FROM exchanges WHERE host IN (`+strings.Join(placeholders, ",")+`) ORDER BY ts,id`, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	snapshot := ArchiveSnapshot{Version: archiveVersionV2}
	blobs := map[string]struct{}{}
	var legacyPaths []string
	for rows.Next() {
		var item ArchiveExchange
		var legacyPath string
		if err := rows.Scan(&item.ID, &item.TS, &item.Host, &item.Method, &item.URLTemplate,
			&item.URL, &item.Status, &item.ContentType, &item.ReqLen, &item.RespLen, &legacyPath); err != nil {
			return 0, err
		}
		legacyPaths = append(legacyPaths, legacyPath)
		snapshot.Exchanges = append(snapshot.Exchanges, item)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	_ = rows.Close()

	ids := make([]string, len(snapshot.Exchanges))
	for i := range snapshot.Exchanges {
		ids[i] = snapshot.Exchanges[i].ID
	}
	// One body query for the whole export, and one for its rewrite provenance:
	// this used to be a query (plus two more) per exchange.
	bodies, err := t.loadExchangeBodies(ids)
	if err != nil {
		return 0, err
	}
	for i := range snapshot.Exchanges {
		item := &snapshot.Exchanges[i]
		if b, ok := bodies[item.ID]; ok {
			item.ReqHead, item.ReqBody = b.reqHead, b.reqBody
			item.ReqBlob, item.RespBlob = b.reqBlob, b.respBlob
			item.RespHead, item.RespBody = b.respHead, b.respBody
		} else if strings.TrimSpace(legacyPaths[i]) != "" {
			if legacyDir, ok := t.legacyExchangePath(legacyPaths[i]); ok {
				req, readErr := os.ReadFile(filepath.Join(legacyDir, "request.http"))
				if readErr != nil && !os.IsNotExist(readErr) {
					return 0, readErr
				}
				resp, readErr := os.ReadFile(filepath.Join(legacyDir, "response.http"))
				if readErr != nil && !os.IsNotExist(readErr) {
					return 0, readErr
				}
				item.ReqHead, item.RespHead = string(req), string(resp)
			}
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				blobs[hash] = struct{}{}
			}
		}
	}
	provenance, err := t.rewriteInfoBatch(ids)
	if err != nil {
		return 0, err
	}
	for i := range snapshot.Exchanges {
		if p, ok := provenance[snapshot.Exchanges[i].ID]; ok && p.rewritten {
			snapshot.Exchanges[i].Rewritten = true
			snapshot.Exchanges[i].RewriteRuleIDs = p.ruleIDs
		}
	}
	if len(blobs) > 0 {
		snapshot.Blobs = make([]string, 0, len(blobs))
		for hash := range blobs {
			snapshot.Blobs = append(snapshot.Blobs, hash)
		}
		sort.Strings(snapshot.Blobs)
		for _, hash := range snapshot.Blobs {
			source, err := t.blobPath(hash)
			if err != nil {
				return 0, err
			}
			data, err := os.ReadFile(source)
			if err != nil {
				return 0, err
			}
			if err := os.WriteFile(filepath.Join(dir, "blobs", hash+".bin"), data, 0o600); err != nil {
				return 0, err
			}
		}
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		return 0, err
	}
	return int64(len(snapshot.Exchanges)), nil
}

// ImportArchive imports only missing exchange IDs. Current hot rows always win,
// and repeated restore attempts are safe after a partial external failure.
// Version 1 archives carry no rewrite provenance (imported as unrewritten).
// Version 2 archives carry per-exchange rewritten + rewrite_rule_ids and
// reconstruct minimal applied rows in exchange_rewrites (phase='archived',
// outcome='applied', rule_snapshot=NULL) so RewriteInfo and the rewritten list
// filter return the same provenance without inventing a rule snapshot.
func (t *Traffic) ImportArchive(dir string) (int64, error) {
	if t == nil {
		return 0, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return 0, err
	}
	if snapshot.Version != archiveVersionV1 && snapshot.Version != archiveVersionV2 {
		return 0, fmt.Errorf("unsupported traffic archive version %d", snapshot.Version)
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	for _, hash := range snapshot.Blobs {
		if !blobHashRe.MatchString(hash) {
			return 0, fmt.Errorf("invalid archived traffic blob %q", hash)
		}
		data, err := os.ReadFile(filepath.Join(dir, "blobs", hash+".bin"))
		if err != nil {
			return 0, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != hash {
			return 0, fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		destination := filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin")
		if _, err := os.Stat(destination); os.IsNotExist(err) {
			if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
				return 0, err
			}
			if err := os.WriteFile(destination, data, 0o644); err != nil {
				return 0, err
			}
		}
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var imported int64
	for _, item := range snapshot.Exchanges {
		res, err := tx.Exec(`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, item.ID, item.TS, item.Host, item.Method, item.URLTemplate,
			item.URL, item.Status, item.ContentType, item.ReqLen, item.RespLen)
		if err != nil {
			return imported, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, item.ID, item.ReqHead, item.ReqBody, nullIfEmpty(item.ReqBlob),
			item.RespHead, item.RespBody, nullIfEmpty(item.RespBlob)); err != nil {
			return imported, err
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, item.ID); err != nil {
					return imported, err
				}
			}
		}
		if snapshot.Version >= archiveVersionV2 && item.Rewritten {
			if err := insertArchivedRewriteProvenance(tx, item.ID, item.RewriteRuleIDs); err != nil {
				return imported, err
			}
		}
		if t.fts {
			var rowID int64
			if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, item.ID).Scan(&rowID); err != nil {
				return imported, err
			}
			content := strings.Join([]string{item.URL, item.ReqHead, string(item.ReqBody), item.RespHead, string(item.RespBody)}, "\n")
			if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
				return imported, err
			}
		}
		imported++
	}
	if err := tx.Commit(); err != nil {
		return imported, err
	}
	return imported, nil
}

// insertArchivedRewriteProvenance writes minimal applied rows so RewriteInfo
// and the traffic list's rewritten flag/filter return the exact archived
// provenance without fabricating a rule snapshot or request/response phase.
func insertArchivedRewriteProvenance(tx *sql.Tx, exchangeID string, ruleIDs []int64) error {
	ids := normalizeArchiveRuleIDs(ruleIDs)
	if len(ids) == 0 {
		_, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,0,'archived',NULL,'applied','archived')`, exchangeID)
		return err
	}
	for seq, rid := range ids {
		if _, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,?,'archived',?,'applied','archived')`, exchangeID, seq, rid); err != nil {
			return err
		}
	}
	return nil
}

func normalizeArchiveRuleIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// exportQueryChunk bounds one IN (...) lookup. SQLite limits a statement's
// bound parameters, and an export can ask for thousands of ids.
const exportQueryChunk = 500

// exchangeBodies is one exchange's stored heads and bodies as read back for
// export, before spilled blobs and the legacy tree are resolved.
type exchangeBodies struct {
	reqHead, respHead string
	reqBody, respBody []byte
	reqBlob, respBlob string
}

// loadExchangeBodies reads the body rows of many exchanges with one query per
// chunk of ids instead of one query per exchange. An exchange missing from the
// result has no body row: it was recorded before bodies moved into SQLite.
func (t *Traffic) loadExchangeBodies(ids []string) (map[string]exchangeBodies, error) {
	out := make(map[string]exchangeBodies, len(ids))
	for start := 0; start < len(ids); start += exportQueryChunk {
		end := start + exportQueryChunk
		if end > len(ids) {
			end = len(ids)
		}
		part := ids[start:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		rows, err := t.db.Query(`SELECT id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob
FROM exchange_bodies WHERE id IN (`+placeholders+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var b exchangeBodies
			var reqBlob, respBlob sql.NullString
			if err := rows.Scan(&id, &b.reqHead, &b.reqBody, &reqBlob, &b.respHead, &b.respBody, &respBlob); err != nil {
				rows.Close()
				return nil, err
			}
			b.reqBlob, b.respBlob = reqBlob.String, respBlob.String
			out[id] = b
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// rewriteProvenance is one exchange's applied rewrite rules, deduplicated and in
// ascending rule-id order — exactly what RewriteInfo reports for one exchange.
type rewriteProvenance struct {
	rewritten bool
	ruleIDs   []int64
}

// rewriteInfoBatch reads the rewrite provenance of many exchanges with one query
// per chunk; RewriteInfo per exchange was two queries per exported row.
func (t *Traffic) rewriteInfoBatch(ids []string) (map[string]rewriteProvenance, error) {
	out := make(map[string]rewriteProvenance, len(ids))
	for start := 0; start < len(ids); start += exportQueryChunk {
		end := start + exportQueryChunk
		if end > len(ids) {
			end = len(ids)
		}
		part := ids[start:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		rows, err := t.db.Query(`SELECT DISTINCT exchange_id,rule_id FROM exchange_rewrites
WHERE outcome='applied' AND exchange_id IN (`+placeholders+`) ORDER BY exchange_id,rule_id`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var ruleID sql.NullInt64
			if err := rows.Scan(&id, &ruleID); err != nil {
				rows.Close()
				return nil, err
			}
			p := out[id]
			p.rewritten = true
			if ruleID.Valid {
				p.ruleIDs = append(p.ruleIDs, ruleID.Int64)
			}
			out[id] = p
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func uniqueArchiveHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

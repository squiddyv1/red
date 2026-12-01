package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func newDuplicateAPIServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: td, tasks: map[string]*Task{}},
		convRuns: newChatRuns(), taskChatRuns: newChatRuns()}
	t.Cleanup(func() {
		cancel()
		pg.Close()
	})
	return s, pg
}

func newDuplicateAPITask(t *testing.T, pg *db.DB) *db.Task {
	t.Helper()
	task, err := pg.CreateTask("duplicate api test", "duplicate api test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteTaskCascade(task.ID, true, true) })
	return task
}

func recordDuplicateAPIFindings(t *testing.T, pg *db.DB, task *db.Task) (*db.RecordedFinding, *db.RecordedFinding) {
	t.Helper()
	record := func(in db.RecordFindingInput) *db.RecordedFinding {
		in.TaskID = task.ID
		in.Worker = "test"
		out, err := pg.Exploration(task.ExplorationID).RecordFinding(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	primary := record(db.RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error-based SQL injection in the search API",
		Severity:  db.SeverityMedium,
		Summary:   "The q parameter is injectable and returns verbose database errors",
	})
	duplicate := record(db.RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Error based SQL injection in the search API",
		Severity:  db.SeverityCritical,
		Summary:   "The q parameter is injectable and returns verbose database errors on the search endpoint",
	})
	if duplicate.DuplicateReview == nil {
		t.Fatal("fixture did not create a duplicate review")
	}
	return primary, duplicate
}

func duplicateAPIRequest(s *Server, method, path string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	switch {
	case strings.HasSuffix(path, "/resolve"):
		rest := strings.TrimPrefix(path, "/api/exploration/findings/duplicates/")
		id := strings.TrimSuffix(rest, "/resolve")
		r.SetPathValue("id", id)
		s.resolveFindingDuplicate(w, r)
	default:
		s.findingDuplicates(w, r)
	}
	return w
}

func decodeDuplicateBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad json %q: %v", w.Body.String(), err)
	}
	return out
}

func TestFindingDuplicatesListRequiresTask(t *testing.T) {
	s, _ := newDuplicateAPIServer(t)
	w := duplicateAPIRequest(s, http.MethodGet, "/api/exploration/findings/duplicates", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	w = duplicateAPIRequest(s, http.MethodGet, "/api/exploration/findings/duplicates?task=nope", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad task status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestFindingDuplicatesListAndResolve(t *testing.T) {
	s, pg := newDuplicateAPIServer(t)
	task := newDuplicateAPITask(t, pg)
	primary, duplicate := recordDuplicateAPIFindings(t, pg, task)

	w := duplicateAPIRequest(s, http.MethodGet, "/api/exploration/findings/duplicates?task="+strconv.FormatInt(task.ID, 10), "")
	if w.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", w.Code, w.Body.String())
	}
	body := decodeDuplicateBody(t, w)
	items, _ := body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items=%v", body)
	}
	item, _ := items[0].(map[string]any)
	if item["id"] == nil || item["reason"] == "" {
		t.Fatalf("item=%v", item)
	}
	primaryJSON, _ := item["primary"].(map[string]any)
	duplicateJSON, _ := item["duplicate"].(map[string]any)
	if primaryJSON["id"] != strconv.FormatInt(primary.FindingID, 10) {
		t.Fatalf("primary=%v, want %d", primaryJSON, primary.FindingID)
	}
	if duplicateJSON["id"] != strconv.FormatInt(duplicate.FindingID, 10) {
		t.Fatalf("duplicate=%v, want %d", duplicateJSON, duplicate.FindingID)
	}
	if duplicateJSON["created_at"] == nil || duplicateJSON["status"] != db.FindingPending {
		t.Fatalf("duplicate=%v", duplicateJSON)
	}
	reviewID := item["id"].(string)

	// Unknown review and bad ids.
	if w = duplicateAPIRequest(s, http.MethodPost, "/api/exploration/findings/duplicates/0/resolve", `{"action":"keep"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad id status=%d body=%s", w.Code, w.Body.String())
	}
	if w = duplicateAPIRequest(s, http.MethodPost, "/api/exploration/findings/duplicates/99999999/resolve", `{"action":"keep"}`); w.Code != http.StatusNotFound {
		t.Fatalf("unknown review status=%d body=%s", w.Code, w.Body.String())
	}
	if w = duplicateAPIRequest(s, http.MethodPost, "/api/exploration/findings/duplicates/"+reviewID+"/resolve", `{"action":"merge"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad action status=%d body=%s", w.Code, w.Body.String())
	}

	// Keep both.
	w = duplicateAPIRequest(s, http.MethodPost, "/api/exploration/findings/duplicates/"+reviewID+"/resolve", `{"action":"keep"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("keep status=%d body=%s", w.Code, w.Body.String())
	}
	if out := decodeDuplicateBody(t, w); out["status"] != db.FindingDuplicateKeptSeparate {
		t.Fatalf("keep body=%v", out)
	}
	// A resolved review is a conflict.
	if w = duplicateAPIRequest(s, http.MethodPost, "/api/exploration/findings/duplicates/"+reviewID+"/resolve", `{"action":"keep"}`); w.Code != http.StatusConflict {
		t.Fatalf("resolved status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestFindingDuplicateResolveConsolidates(t *testing.T) {
	s, pg := newDuplicateAPIServer(t)
	task := newDuplicateAPITask(t, pg)
	primary, duplicate := recordDuplicateAPIFindings(t, pg, task)

	w := duplicateAPIRequest(s, http.MethodGet, "/api/exploration/findings/duplicates?task="+strconv.FormatInt(task.ID, 10), "")
	body := decodeDuplicateBody(t, w)
	items, _ := body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items=%v", body)
	}
	reviewID := items[0].(map[string]any)["id"].(string)

	w = duplicateAPIRequest(s, http.MethodPost, "/api/exploration/findings/duplicates/"+reviewID+"/resolve", `{"action":"consolidate"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("consolidate status=%d body=%s", w.Code, w.Body.String())
	}
	out := decodeDuplicateBody(t, w)
	if out["id"] != reviewID || out["status"] != db.FindingDuplicateConsolidated {
		t.Fatalf("body=%v", out)
	}
	if out["primary_finding_id"] != strconv.FormatInt(primary.FindingID, 10) {
		t.Fatalf("primary_finding_id=%v, want %d", out["primary_finding_id"], primary.FindingID)
	}
	merged, err := pg.GetFinding(primary.FindingID)
	if err != nil || merged == nil || merged.Severity != db.SeverityCritical {
		t.Fatalf("merged primary=%+v err=%v", merged, err)
	}
	dupRow, err := pg.GetFinding(duplicate.FindingID)
	if err != nil || dupRow == nil || dupRow.Status != db.FindingDuplicate || dupRow.DuplicateOf == nil || *dupRow.DuplicateOf != primary.FindingID {
		t.Fatalf("duplicate=%+v err=%v", dupRow, err)
	}
}

func TestFindingDuplicateResolveRefusesActiveRetest(t *testing.T) {
	s, pg := newDuplicateAPIServer(t)
	task := newDuplicateAPITask(t, pg)
	_, duplicate := recordDuplicateAPIFindings(t, pg, task)
	if _, err := pg.Exec(`INSERT INTO finding_retests(finding_id,status,snapshot) VALUES($1,'running','{}')`, duplicate.FindingID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM finding_retests WHERE finding_id=$1`, duplicate.FindingID) })

	w := duplicateAPIRequest(s, http.MethodGet, "/api/exploration/findings/duplicates?task="+strconv.FormatInt(task.ID, 10), "")
	body := decodeDuplicateBody(t, w)
	items, _ := body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items=%v", body)
	}
	reviewID := items[0].(map[string]any)["id"].(string)

	w = duplicateAPIRequest(s, http.MethodPost, fmt.Sprintf("/api/exploration/findings/duplicates/%s/resolve", reviewID), `{"action":"consolidate"}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("active retest status=%d body=%s", w.Code, w.Body.String())
	}
}

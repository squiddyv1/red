package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// newBatchFanoutServer builds the real HTTP handler over a manager and returns a
// signed token. The context is already cancelled so background workers (archive,
// scheduler, engine loops) exit before the test manipulates rows directly.
func newBatchFanoutServer(t *testing.T, m *Manager) (http.Handler, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	s := New(ctx, m, dir, dir, dir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return s.Handler(), token
}

func postBatchRequest(t *testing.T, h http.Handler, token, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// assertBatchResponse pins status and the byte-exact JSON body of a batch reply.
func assertBatchResponse(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantBody string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, wantStatus, rec.Body.String())
	}
	if got := rec.Body.String(); got != wantBody {
		t.Fatalf("body mismatch\n got: %q\nwant: %q", got, wantBody)
	}
}

// deleteTaskRows removes the task and any archive row it owns, then closes the
// manager. Registered as a defer so it runs before the deferred m.Close.
func deleteTaskRows(m *Manager, taskID int64) {
	_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
	_ = m.pg.DeleteTask(taskID)
	m.Close()
}

// TestBatchControlJSONContract pins the wire format of the pause/resume batch:
// items keep request order, invalid ids and unknown tasks become per-item
// failures, and a paused task reports ok+status while omitting empty fields.
func TestBatchControlJSONContract(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := m.CreateTask("batch control contract", "pause one", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	defer deleteTaskRows(m, taskID)
	h, token := newBatchFanoutServer(t, m)

	body := fmt.Sprintf(`{"task_ids":[%q,"abc","999999999"],"action":"pause"}`, task.ID)
	rec := postBatchRequest(t, h, token, "/api/tasks/control/batch", body)
	want := fmt.Sprintf(
		`{"items":[{"id":%q,"ok":true,"status":"paused"},{"id":"abc","ok":false,"error":"bad task id"},{"id":"999999999","ok":false,"error":"task not found"}]}`+"\n",
		task.ID)
	assertBatchResponse(t, rec, http.StatusOK, want)
}

// TestTaskCategoryBatchJSONContract pins the batch move reply: a live task
// succeeds, unknown and malformed ids fail per item, and the enclosing map's
// keys serialize in the order encoding/json produces (category before items).
func TestTaskCategoryBatchJSONContract(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := m.CreateTask("batch category contract", "move one", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	defer deleteTaskRows(m, taskID)
	h, token := newBatchFanoutServer(t, m)

	body := fmt.Sprintf(`{"task_ids":[%q,"abc","999999999"],"category_id":null}`, task.ID)
	rec := postBatchRequest(t, h, token, "/api/tasks/category/batch", body)
	want := fmt.Sprintf(
		`{"category":null,"items":[{"id":%q,"ok":true},{"id":"abc","ok":false,"error":"bad task id"},{"id":"999999999","ok":false,"error":"task not found"}]}`+"\n",
		task.ID)
	assertBatchResponse(t, rec, http.StatusOK, want)
}

// TestConversationDeleteBatchJSONContract pins the conversation batch reply: the
// id is a JSON number, surviving conversations report ok, and a missing one
// carries the per-item error.
func TestConversationDeleteBatchJSONContract(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	first, err := m.pg.CreateConversation("mainagent", "batch-json-first", nil)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	second, err := m.pg.CreateConversation("mainagent", "batch-json-second", nil)
	if err != nil {
		_ = m.pg.DeleteConversation(first.ID)
		m.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = m.pg.DeleteConversation(first.ID)
		_ = m.pg.DeleteConversation(second.ID)
		m.Close()
	}()
	h, token := newBatchFanoutServer(t, m)

	missing := int64(1<<62 - 1)
	body := fmt.Sprintf(`{"ids":[%d,%d,%d]}`, first.ID, missing, second.ID)
	rec := postBatchRequest(t, h, token, "/api/conversations/delete/batch", body)
	want := fmt.Sprintf(
		`{"items":[{"id":%d,"ok":true},{"id":%d,"ok":false,"error":"conversation not found"},{"id":%d,"ok":true}]}`+"\n",
		first.ID, missing, second.ID)
	assertBatchResponse(t, rec, http.StatusOK, want)
}

// TestTaskArchiveQueueBatchJSONContract pins the archive-queue batch reply: the
// queued flag has no omitempty (it is always present), invalid task ids are
// reported before the queued item, and archive_id carries the archive row.
func TestTaskArchiveQueueBatchJSONContract(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := m.CreateTask("batch archive contract", "archive one", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	if err := m.pg.SetPaused(taskID, true); err != nil {
		m.Close()
		t.Fatal(err)
	}
	defer deleteTaskRows(m, taskID)
	h, token := newBatchFanoutServer(t, m)
	// Pre-queue the archive so its id is known; the batch upserts the same row.
	archive, err := m.pg.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}

	body := fmt.Sprintf(`{"task_ids":["abc",%q]}`, task.ID)
	rec := postBatchRequest(t, h, token, "/api/tasks/archive/batch", body)
	want := fmt.Sprintf(
		`{"items":[{"id":"abc","ok":false,"queued":false,"error":"invalid task id"},{"id":%q,"ok":true,"queued":true,"archive_id":%d}]}`+"\n",
		task.ID, archive.ID)
	assertBatchResponse(t, rec, http.StatusAccepted, want)
}

// TestTaskArchiveRestoreBatchJSONContract pins the restore batch reply: the
// archive id string is echoed from the request, and a failing id still carries
// its requested value in archive_id (Archive is seeded before the operation).
func TestTaskArchiveRestoreBatchJSONContract(t *testing.T) {
	m, taskID, archiveID := newReadyArchive(t, "restore")
	defer deleteTaskRows(m, taskID)
	h, token := newBatchFanoutServer(t, m)

	body := fmt.Sprintf(`{"archive_ids":[%d,999999]}`, archiveID)
	rec := postBatchRequest(t, h, token, "/api/task-archives/restore/batch", body)
	archiveIDText := strconv.FormatInt(archiveID, 10)
	want := fmt.Sprintf(
		`{"items":[{"id":%q,"ok":true,"queued":true,"archive_id":%d},{"id":"999999","ok":false,"queued":false,"error":"task archive state does not allow this operation","archive_id":999999}]}`+"\n",
		archiveIDText, archiveID)
	assertBatchResponse(t, rec, http.StatusAccepted, want)
}

// TestTaskArchiveDeleteBatchJSONContract pins the delete batch reply on the
// sibling route that shares the same fan-out handler.
func TestTaskArchiveDeleteBatchJSONContract(t *testing.T) {
	m, taskID, archiveID := newReadyArchive(t, "delete")
	defer deleteTaskRows(m, taskID)
	h, token := newBatchFanoutServer(t, m)

	body := fmt.Sprintf(`{"archive_ids":[%d,999999]}`, archiveID)
	rec := postBatchRequest(t, h, token, "/api/task-archives/delete/batch", body)
	archiveIDText := strconv.FormatInt(archiveID, 10)
	want := fmt.Sprintf(
		`{"items":[{"id":%q,"ok":true,"queued":true,"archive_id":%d},{"id":"999999","ok":false,"queued":false,"error":"task archive state does not allow this operation","archive_id":999999}]}`+"\n",
		archiveIDText, archiveID)
	assertBatchResponse(t, rec, http.StatusAccepted, want)
}

// newReadyArchive creates a paused task with one archive row already in the
// 'ready' state so both cold-archive batch routes can act on it. The caller owns
// the manager and must delete the rows and close it.
func newReadyArchive(t *testing.T, label string) (*Manager, int64, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	task, err := m.CreateTask("batch "+label+" contract", label+" one", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	if err := m.pg.SetPaused(taskID, true); err != nil {
		m.Close()
		t.Fatal(err)
	}
	archive, err := m.pg.QueueTaskArchive(taskID)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE task_archives SET state='ready' WHERE id=$1`, archive.ID); err != nil {
		m.Close()
		t.Fatal(err)
	}
	return m, taskID, archive.ID
}

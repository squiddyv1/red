package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestTaskArchiveAPIQueueListAndLimits(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("archive api", "verify 202", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = m.pg.DeleteTask(taskID)
	}()

	// Start with an already-cancelled context so the background archive worker
	// exits before these route-contract assertions enqueue work.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		s.Handler().ServeHTTP(recorder, req)
		return recorder
	}

	recorder := request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusConflict {
		t.Fatalf("running archive status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	recorder = request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("archive queue status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var queued struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.ID <= 0 || queued.State != "archive_queued" {
		t.Fatalf("unexpected queue response: %+v", queued)
	}

	recorder = request(http.MethodGet, "/api/task-archives?page=1&size=10&q="+task.ID, "")
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), fmt.Sprintf(`"task_id":%d`, taskID)) {
		t.Fatalf("archive list status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	ids := make([]string, 101)
	for index := range ids {
		ids[index] = strconv.Itoa(index + 1)
	}
	body, _ := json.Marshal(map[string]any{"task_ids": ids})
	recorder = request(http.MethodPost, "/api/tasks/archive/batch", string(body))
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "100") {
		t.Fatalf("oversized batch status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

// archiveDeleteClient records Delete calls and lets a case choose the error, so
// the release helper can be checked without a runner.
type archiveDeleteClient struct {
	*stubSandboxClient
	deleteFn func(context.Context, string) error
}

func (c *archiveDeleteClient) Delete(ctx context.Context, id string) (sandbox.DeleteResponse, error) {
	c.stubSandboxClient.mu.Lock()
	c.stubSandboxClient.deletes = append(c.stubSandboxClient.deletes, id)
	c.stubSandboxClient.mu.Unlock()
	return sandbox.DeleteResponse{Deleted: true}, c.deleteFn(ctx, id)
}

// Directory staging and installing a restore both move files under the worker's
// bind mount: the task sandbox must be deleted first, bounded, tolerating an
// already-gone runner, and required mode fails closed without a client.
func TestArchiveDeletesTaskSandboxBeforeStaging(t *testing.T) {
	var gotID string
	bounded := false
	client := &archiveDeleteClient{
		stubSandboxClient: &stubSandboxClient{},
		deleteFn: func(ctx context.Context, id string) error {
			gotID = id
			_, bounded = ctx.Deadline()
			return nil
		},
	}
	s := &Server{ctx: context.Background(), sandboxMode: sandbox.ModeRequired, sandboxClient: client}
	if err := s.releaseTaskArchiveSandbox("42"); err != nil {
		t.Fatal(err)
	}
	if gotID != "42" || len(client.deletes) != 1 {
		t.Fatalf("Delete id=%q calls=%v, want one call for 42", gotID, client.deletes)
	}
	if !bounded {
		t.Fatal("sandbox deletion was not bounded by a deadline")
	}

	// A deleted sandbox (even wrapped) is success on retry.
	client.deleteFn = func(context.Context, string) error { return fmt.Errorf("gone: %w", sandbox.ErrNotFound) }
	if err := s.releaseTaskArchiveSandbox("42"); err != nil {
		t.Fatalf("ErrNotFound: %v", err)
	}
	// Any other failure must stop staging.
	wantErr := errors.New("runner failed")
	client.deleteFn = func(context.Context, string) error { return wantErr }
	if err := s.releaseTaskArchiveSandbox("42"); !errors.Is(err, wantErr) {
		t.Fatalf("failure = %v, want %v", err, wantErr)
	}

	// Required mode with no runner fails closed instead of moving files.
	bare := &Server{ctx: context.Background(), sandboxMode: sandbox.ModeRequired}
	if err := bare.releaseTaskArchiveSandbox("42"); !errors.Is(err, sandbox.ErrRunnerUnavailable) {
		t.Fatalf("required without a client: %v", err)
	}
	// Off mode never calls the runner.
	off := &Server{ctx: context.Background(), sandboxMode: sandbox.ModeOff, sandboxClient: &archiveDeleteClient{
		stubSandboxClient: &stubSandboxClient{},
		deleteFn:          func(context.Context, string) error { t.Fatal("off mode called Delete"); return nil },
	}}
	if err := off.releaseTaskArchiveSandbox("42"); err != nil {
		t.Fatal(err)
	}
}

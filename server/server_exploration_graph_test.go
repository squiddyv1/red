package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestExplorationGraphETag pins the 200 body and the 304 round trip: the graph
// tab sends the previous ETag, gets 304 with no body, and a later full 200 is
// byte-identical to the first. A changed graph must produce a different ETag.
func TestExplorationGraphETag(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	task, err := m.CreateTaskWithOptions("graph etag", "prove the cache", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := task.Store.AddGoal(map[string]any{"goal": "first goal"}, "test"); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	fetch := func(ifNoneMatch string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/exploration/graph?task="+task.ID, nil)
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		rec := httptest.NewRecorder()
		s.explorationGraph(rec, req)
		return rec
	}

	first := fetch("")
	if first.Code != http.StatusOK {
		t.Fatalf("first GET status=%d body=%s", first.Code, first.Body.String())
	}
	body := append([]byte(nil), first.Body.Bytes()...)
	if len(body) == 0 {
		t.Fatal("first GET returned an empty body")
	}
	etag := first.Header().Get("ETag")
	if !strings.HasPrefix(etag, `W/"`) {
		t.Fatalf("ETag = %q, want a weak validator", etag)
	}

	notModified := fetch(etag)
	if notModified.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match status=%d body=%s", notModified.Code, notModified.Body.String())
	}
	if notModified.Body.Len() != 0 {
		t.Fatalf("304 carried a body: %q", notModified.Body.String())
	}
	if got := notModified.Header().Get("ETag"); got != etag {
		t.Fatalf("304 ETag = %q, want %q", got, etag)
	}

	again := fetch("")
	if again.Code != http.StatusOK {
		t.Fatalf("repeat GET status=%d body=%s", again.Code, again.Body.String())
	}
	if !bytes.Equal(again.Body.Bytes(), body) {
		t.Fatal("repeat GET body differs from the first 200 body")
	}

	if _, err := task.Store.AddGoal(map[string]any{"goal": "second goal"}, "test"); err != nil {
		t.Fatal(err)
	}
	changed := fetch(etag)
	if changed.Code != http.StatusOK {
		t.Fatalf("changed GET status=%d body=%s", changed.Code, changed.Body.String())
	}
	if got := changed.Header().Get("ETag"); got == etag {
		t.Fatal("ETag did not change after the graph changed")
	}
	if bytes.Equal(changed.Body.Bytes(), body) {
		t.Fatal("changed GET body equals the old body")
	}
}

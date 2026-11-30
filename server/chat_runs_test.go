package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// Task chat and the conversation page both track in-flight runs with a busy
// marker plus a per-run cancel func. These tests pin the observable behavior of
// both call sites (register, reject a duplicate start, cancel, finish cleanup)
// so sharing the bookkeeping cannot change it.

func newTaskChatBookkeepingServer(t *testing.T) *Server {
	t.Helper()
	task := &Task{ID: "7"}
	m := &Manager{tasks: map[string]*Task{task.ID: task}}
	return &Server{
		m:          m,
		engine:     NewEngine(nil),
		ctx:        context.Background(),
		chatBusy:   map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
}

func markChatBusy(s *Server, key string, cancel context.CancelCauseFunc) {
	s.chatMu.Lock()
	s.chatBusy[key] = true
	if cancel != nil {
		s.chatCancel[key] = cancel
	}
	s.chatMu.Unlock()
}

func chatBusyNow(s *Server, key string) bool {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	return s.chatBusy[key]
}

func TestTaskChatRunBookkeeping(t *testing.T) {
	s := newTaskChatBookkeepingServer(t)
	const key = "7"
	runCtx, runCancel := context.WithCancelCause(context.Background())
	defer runCancel(nil)
	markChatBusy(s, key, runCancel)

	// A second message while the first turn runs is rejected with the same 409.
	rec := httptest.NewRecorder()
	s.chat(rec, httptest.NewRequest(http.MethodPost, "/api/chat?task=7", strings.NewReader(`{"message":"hello"}`)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate start status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "the main agent is still processing the previous message, please wait") {
		t.Fatalf("duplicate start body=%s", rec.Body.String())
	}

	// Status reads the same registration.
	status := httptest.NewRecorder()
	statusReq := httptest.NewRequest(http.MethodGet, "/api/tasks/7/chat/status", nil)
	statusReq.SetPathValue("id", key)
	s.taskChatStatus(status, statusReq)
	var st struct {
		Running bool `json:"running"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &st); err != nil || !st.Running {
		t.Fatalf("status body=%s err=%v, want running", status.Body.String(), err)
	}

	// A manual stop cancels only that run and reports "stopping".
	stop := httptest.NewRecorder()
	stopReq := httptest.NewRequest(http.MethodPost, "/api/tasks/7/chat/stop", nil)
	stopReq.SetPathValue("id", key)
	s.stopChat(stop, stopReq)
	if stop.Code != http.StatusOK || !strings.Contains(stop.Body.String(), `"stopping"`) {
		t.Fatalf("stop status=%d body=%s, want stopping", stop.Code, stop.Body.String())
	}
	if cause := context.Cause(runCtx); cause != agent.AbortChatStoppedByUser {
		t.Fatalf("stop cause=%v, want %v", cause, agent.AbortChatStoppedByUser)
	}
	if s.cancelTaskChat("missing", agent.AbortChatStoppedByUser) {
		t.Fatal("cancel of an unregistered task reported an active run")
	}

	// Finishing the turn clears both entries; the delete barrier then sees it idle.
	s.finishTaskChat(key, runCancel)
	if chatBusyNow(s, key) {
		t.Fatal("finish left the task chat busy")
	}
	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	if err := s.waitTaskQuiescent(waitCtx, key); err != nil {
		t.Fatalf("wait for quiescence after finish: %v", err)
	}
}

func TestTaskChatFinishCancelsWithTurnFinished(t *testing.T) {
	s := newTaskChatBookkeepingServer(t)
	const key = "7"
	runCtx, runCancel := context.WithCancelCause(context.Background())
	markChatBusy(s, key, runCancel)

	s.finishTaskChat(key, runCancel)
	if cause := context.Cause(runCtx); cause != agent.AbortChatTurnFinished {
		t.Fatalf("finish cause=%v, want %v", cause, agent.AbortChatTurnFinished)
	}
	if chatBusyNow(s, key) {
		t.Fatal("finish left the task chat busy")
	}
	if s.cancelTaskChat(key, agent.AbortChatStoppedByUser) {
		t.Fatal("finished run is still registered for cancellation")
	}
}

// A stop racing the run's own finish must leave exactly one cleanup and never
// panic or lose the busy marker's removal (exercised under -race).
func TestTaskChatRunBookkeepingConcurrentStopAndFinish(t *testing.T) {
	s := newTaskChatBookkeepingServer(t)
	const key = "7"
	runCtx, runCancel := context.WithCancelCause(context.Background())
	markChatBusy(s, key, runCancel)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				s.cancelTaskChat(key, agent.AbortChatStoppedByUser)
				return
			}
			s.finishTaskChat(key, runCancel)
		}(i)
	}
	wg.Wait()
	if runCtx.Err() == nil {
		t.Fatal("concurrent stop/finish did not cancel the run")
	}
	if chatBusyNow(s, key) {
		t.Fatal("busy marker survived concurrent finish")
	}
}

func TestConversationChatRunBookkeeping(t *testing.T) {
	s, _ := newRetestServer(t)
	c, err := s.m.pg.CreateConversation("auto", "chat run bookkeeping", nil)
	if err != nil {
		t.Fatal(err)
	}
	idle, err := s.m.pg.CreateConversation("auto", "chat run bookkeeping idle", nil)
	if err != nil {
		t.Fatal(err)
	}
	busyKey := s.convBusyKey(c.ID)
	t.Cleanup(func() {
		s.chatMu.Lock()
		delete(s.chatBusy, busyKey)
		delete(s.chatCancel, busyKey)
		s.chatMu.Unlock()
		for _, id := range []int64{c.ID, idle.ID} {
			_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, id)
		}
	})
	// The provider must never be reached: every turn here is rejected or stopped
	// before the agent runs.
	setRetestProvider(s, retestProvider{})

	markChatBusy(s, busyKey, nil)

	// A second message while the turn runs is rejected with the same 409.
	rec := retestRequest(s.pgSendConversationMessage, http.MethodPost, c.ID, `{"message":"hello"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate start status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "This conversation is still processing the previous message; please wait") {
		t.Fatalf("duplicate start body=%s", rec.Body.String())
	}

	// The message tail and the list both report the run as running.
	var tail struct {
		Running bool `json:"running"`
	}
	msgs := retestRequest(s.pgConversationMessages, http.MethodGet, c.ID, "")
	if msgs.Code != http.StatusOK {
		t.Fatalf("messages status=%d body=%s", msgs.Code, msgs.Body.String())
	}
	if err := json.Unmarshal(msgs.Body.Bytes(), &tail); err != nil || !tail.Running {
		t.Fatalf("messages body=%s err=%v, want running", msgs.Body.String(), err)
	}
	list := retestRequest(s.pgListConversations, http.MethodGet, 0, "")
	if list.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", list.Code, list.Body.String())
	}
	var listed struct {
		Conversations []conversationListItem `json:"conversations"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range listed.Conversations {
		if item.ID == c.ID {
			found = true
			if !item.Running {
				t.Fatal("list reported a busy conversation as idle")
			}
		}
	}
	if !found {
		t.Fatal("conversation missing from the list")
	}

	// Registering the run's cancel func makes a manual stop reach it.
	runCtx, runCancel := s.conversationRunContext(c.ID, busyKey)
	stop := retestRequest(s.pgStopConversation, http.MethodPost, c.ID, "")
	if stop.Code != http.StatusOK || !strings.Contains(stop.Body.String(), `"stopping"`) {
		t.Fatalf("stop status=%d body=%s, want stopping", stop.Code, stop.Body.String())
	}
	if cause := context.Cause(runCtx); cause != agent.AbortChatStoppedByUser {
		t.Fatalf("stop cause=%v, want %v", cause, agent.AbortChatStoppedByUser)
	}
	runCancel(nil)

	// A conversation with no registered run stops as idle.
	idleStop := retestRequest(s.pgStopConversation, http.MethodPost, idle.ID, "")
	if idleStop.Code != http.StatusOK || !strings.Contains(idleStop.Body.String(), `"idle"`) {
		t.Fatalf("idle stop status=%d body=%s, want idle", idleStop.Code, idleStop.Body.String())
	}
}

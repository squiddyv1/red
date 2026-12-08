package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestStageAskOperatorImage(t *testing.T) {
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "tasks", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(taskDir, "shot.png")
	if err := os.WriteFile(src, []byte("fakepng"), 0o644); err != nil {
		t.Fatal(err)
	}

	// no image -> no attachment
	att, err := stageAskOperatorImage(dir, "7", "")
	if err != nil || att != nil {
		t.Fatalf("empty src: att=%v err=%v", att, err)
	}

	// relative path from the task working directory (the agent CWD)
	att, err = stageAskOperatorImage(dir, "7", "shot.png")
	if err != nil || len(att) != 1 {
		t.Fatalf("valid src: att=%v err=%v", att, err)
	}
	if !strings.HasPrefix(att[0].Path, "uploads/ask-operator-") || !strings.HasSuffix(att[0].Path, ".png") {
		t.Fatalf("unexpected attachment path %q", att[0].Path)
	}
	if _, err := os.Stat(filepath.Join(taskDir, "uploads", att[0].Name)); err != nil {
		t.Fatalf("copy missing: %v", err)
	}

	// an absolute path is accepted while it stays inside the task dir
	att, err = stageAskOperatorImage(dir, "7", src)
	if err != nil || len(att) != 1 {
		t.Fatalf("absolute inside task dir: att=%v err=%v", att, err)
	}

	// wrong extension rejected
	bad := filepath.Join(taskDir, "payload.exe")
	if err := os.WriteFile(bad, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := stageAskOperatorImage(dir, "7", "payload.exe"); err == nil || !strings.Contains(err.Error(), "png/jpg") {
		t.Fatalf("expected extension rejection, got %v", err)
	}

	// missing file rejected
	if _, err := stageAskOperatorImage(dir, "7", "nope.png"); err == nil {
		t.Fatal("expected missing-file rejection")
	}

	outside := filepath.Join(dir, "outside.png")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := stageAskOperatorImage(dir, "7", filepath.Join("..", "..", "outside.png")); err == nil {
		t.Fatal("expected .. rejection")
	}
	if _, err := stageAskOperatorImage(dir, "7", outside); err == nil {
		t.Fatal("expected outside-path rejection")
	}

	otherDir := filepath.Join(dir, "tasks", "8")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(otherDir, "shot.png")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := stageAskOperatorImage(dir, "7", other); err == nil {
		t.Fatal("expected other-task rejection")
	}

	link := filepath.Join(taskDir, "link.png")
	if err := os.Symlink(outside, link); err != nil {
		t.Logf("symlink test skipped: %v", err)
	} else if _, err := stageAskOperatorImage(dir, "7", "link.png"); err == nil {
		t.Fatal("expected symlink-out rejection")
	}
}

// uploads/ swapped for a symlink must not redirect the copy outside the task.
func TestStageAskOperatorImageRejectsUploadsSymlink(t *testing.T) {
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "tasks", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "shot.png"), []byte("fakepng"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(taskDir, "uploads")); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	if att, err := stageAskOperatorImage(dir, "7", "shot.png"); err == nil {
		t.Fatalf("staged %v through a symlinked uploads directory", att)
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("wrote %d file(s) outside the task", len(entries))
	}
}

// The task-rooted open must refuse a file swapped after it was listed, and a
// symlink that leaves the task root.
func TestOpenAskOperatorImageRefusesSwap(t *testing.T) {
	taskDir := t.TempDir()
	src := filepath.Join(taskDir, "shot.png")
	if err := os.WriteFile(src, []byte("fakepng"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(taskDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lst, err := root.Lstat("shot.png")
	if err != nil {
		t.Fatal(err)
	}
	f, err := openAskOperatorImage(root, "shot.png", lst)
	if err != nil {
		t.Fatalf("unchanged file: %v", err)
	}
	f.Close()

	other := filepath.Join(taskDir, "other.png")
	if err := os.WriteFile(other, []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, src); err != nil {
		t.Fatal(err)
	}
	if f, err := openAskOperatorImage(root, "shot.png", lst); err == nil {
		f.Close()
		t.Fatal("opened a file that replaced the checked one")
	}

	outside := filepath.Join(t.TempDir(), "outside.png")
	if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, src); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	if lst, err = root.Lstat("shot.png"); err != nil {
		t.Fatal(err)
	}
	if f, err := openAskOperatorImage(root, "shot.png", lst); err == nil {
		f.Close()
		t.Fatal("opened the target of a symlink that replaced the checked file")
	}
}

// A symlink inside the task directory must not lead to a sibling directory.
func TestStageAskOperatorImageRejectsSiblingSymlink(t *testing.T) {
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "tasks", "7")
	otherDir := filepath.Join(dir, "tasks", "8")
	for _, d := range []string{taskDir, otherDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(otherDir, "shot.png"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "8"), filepath.Join(taskDir, "sibling")); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	if att, err := stageAskOperatorImage(dir, "7", filepath.Join("sibling", "shot.png")); err == nil {
		t.Fatalf("staged %v through a sibling symlink", att)
	}
}

// The emitted activity must carry the {text, attachments} Detail shape the
// transcript parser expects, so the operator sees the question with the
// attachment card for the screenshot.
func TestAskOperatorActivityShape(t *testing.T) {
	att := []chatAttachment{{Name: "ask-operator-1.png", Path: "uploads/ask-operator-1.png", Size: 7}}
	a := userActivityWithAttachments("worker", "OPERATOR INPUT REQUESTED: solve the captcha", att)
	if a.Kind != "user" || a.Worker != "worker" {
		t.Fatalf("unexpected activity kind/worker: %+v", a)
	}
	var parsed struct {
		Text        string           `json:"text"`
		Attachments []chatAttachment `json:"attachments"`
	}
	if err := json.Unmarshal([]byte(a.Detail), &parsed); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(parsed.Text, "OPERATOR INPUT REQUESTED") || len(parsed.Attachments) != 1 || parsed.Attachments[0].Path != att[0].Path {
		t.Fatalf("unexpected detail payload: %+v", parsed)
	}
}

// When the run recorded an egress denial but the live Task Scope now permits the
// denied host, ask_operator must not pause: it tells the worker to retry.
func TestAskOperatorDoesNotPauseWhenScopeAlreadyPermits(t *testing.T) {
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7, IntentID: 9})
	ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{
		TaskID:       "7",
		ScopeDomains: []string{"api.example.test"},
	})
	agent.RecordScopeDenials(ctx, `egress denied: domain "api.example.test" is not in task scope`)

	res, err := (&Server{}).toolAskOperator().Call(ctx, json.RawMessage(`{"question":"approve egress for api.example.test"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("ask_operator returned an error: %q", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "Task Scope already permits") {
		t.Fatalf("result = %q, want the retry instruction", res.Flatten())
	}
}

// claimRunningIntent creates an intent and claims it, so the pause control branch
// accepts it, and pre-completes its work handle so ControlWork returns at once.
func claimRunningIntent(t *testing.T, g *gateServer, st *db.ExplorationStore, summary string) int64 {
	t.Helper()
	iid, err := st.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := st.ClaimIntent(iid, "work#1"); err != nil || !claimed {
		t.Fatalf("claim intent: claimed=%v err=%v", claimed, err)
	}
	_, workCancel := context.WithCancelCause(context.Background())
	g.s.engine.registerWork(iid, workCancel)
	g.s.engine.workMu.Lock()
	g.s.engine.work[iid].done <- nil
	g.s.engine.workMu.Unlock()
	t.Cleanup(func() {
		g.s.engine.workMu.Lock()
		delete(g.s.engine.work, iid)
		g.s.engine.workMu.Unlock()
	})
	return iid
}

func newestWorkerUserActivity(t *testing.T, st *db.ExplorationStore, iid int64) db.Activity {
	t.Helper()
	acts, _, err := st.ActivityList(&iid, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(acts) - 1; i >= 0; i-- {
		if acts[i].Worker == "worker" && acts[i].Kind == "user" {
			return acts[i]
		}
	}
	t.Fatal("no worker operator-input activity recorded")
	return db.Activity{}
}

// With a recorded denial the scope still blocks, ask_operator pauses as before
// (a turn-boundary request) and tags the wait with the denied hosts so a scope
// write can reopen it.
func TestAskOperatorPausesAwaitingTaskScope(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	st := g.m.pg.Exploration(task.ExpID)
	iid, err := st.AddIntent(map[string]any{"summary": "needs egress"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	pr := &agent.PauseRequest{}
	ctx := agent.WithPauseRequest(context.Background(), pr)
	ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID, ExplorationID: task.ExpID, IntentID: iid})
	ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: task.ID})
	agent.RecordScopeDenials(ctx, `egress denied: domain "blocked.example.test" is not in task scope`)

	res, err := g.s.toolAskOperator().Call(ctx, json.RawMessage(`{"question":"approve egress for blocked.example.test"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("ask_operator returned an error: %q", res.Flatten())
	}
	if !pr.Requested() {
		t.Fatal("ask_operator did not request the pause")
	}
	act := newestWorkerUserActivity(t, st, iid)
	var meta struct {
		Awaiting string   `json:"awaiting"`
		Hosts    []string `json:"hosts"`
	}
	if err := json.Unmarshal(act.Metadata, &meta); err != nil {
		t.Fatalf("metadata %q: %v", act.Metadata, err)
	}
	if meta.Awaiting != "task_scope" || len(meta.Hosts) != 1 || meta.Hosts[0] != "blocked.example.test" {
		t.Fatalf("metadata = %s, want awaiting=task_scope hosts=[blocked.example.test]", act.Metadata)
	}
}

// A run without recorded denials behaves exactly as before: it pauses (a
// turn-boundary request) and the activity carries no awaiting tag.
func TestAskOperatorWithoutDenialsUnchanged(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	st := g.m.pg.Exploration(task.ExpID)
	iid, err := st.AddIntent(map[string]any{"summary": "captcha"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	pr := &agent.PauseRequest{}
	ctx := agent.WithPauseRequest(context.Background(), pr)
	ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID, ExplorationID: task.ExpID, IntentID: iid})
	ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: task.ID})
	res, err := g.s.toolAskOperator().Call(ctx, json.RawMessage(`{"question":"what is the 6-digit code?"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("ask_operator returned an error: %q", res.Flatten())
	}
	if !pr.Requested() || pr.Reason() != "what is the 6-digit code?" {
		t.Fatalf("pause request = %v %q, want it requested with the question", pr.Requested(), pr.Reason())
	}
	act := newestWorkerUserActivity(t, st, iid)
	var meta map[string]any
	if err := json.Unmarshal(act.Metadata, &meta); err != nil {
		t.Fatalf("metadata %q: %v", act.Metadata, err)
	}
	if len(meta) != 0 {
		t.Fatalf("metadata = %s, want none", act.Metadata)
	}
}

// The tool description must tell agents what to do on environmental blocks:
// hand the operator one copy-pastable command instead of retrying or hunting
// for bypasses. Pattern adapted from bug-bounty-hunting-prompts (MIT).
func TestAskOperatorEnvHandoffGuidance(t *testing.T) {
	desc := (&Server{}).toolAskOperator().Description()
	for _, marker := range []string{"copy-pastable", "do not retry or work around"} {
		if !strings.Contains(desc, marker) {
			t.Errorf("ask_operator description missing marker %q", marker)
		}
	}
}

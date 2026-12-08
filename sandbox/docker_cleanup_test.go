package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDocker is a minimal Docker Engine API stub over a unix socket. It records
// the request sequence so tests can assert cleanup ordering, and lets each test
// fail specific delete calls.
type fakeDocker struct {
	mu          sync.Mutex
	calls       []string
	execStatus  int            // POST /containers/{id}/exec, 0 means 200
	execStart   int            // POST /exec/{id}/start, 0 means 200
	execExit    int            // GET /exec/{id}/json ExitCode (Running is always false)
	execDelay   time.Duration  // delay before GET /exec/{id}/json answers
	deleteCode  map[string]int // container name -> status, 0 means 204
	networkCode int            // 0 means 204
}

func (f *fakeDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+p)
	f.mu.Unlock()

	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		if f.execStatus != 0 {
			w.WriteHeader(f.execStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
		if f.execStart != 0 {
			w.WriteHeader(f.execStart)
			return
		}
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		if f.execDelay > 0 {
			time.Sleep(f.execDelay)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": f.execExit, "Running": false})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		name := strings.TrimPrefix(p, "/containers/")
		if code := f.deleteCode[name]; code >= 300 {
			w.WriteHeader(code)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/networks/"):
		if f.networkCode >= 300 {
			w.WriteHeader(f.networkCode)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeDocker) seen(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func newFakeDockerBackend(t *testing.T, f *fakeDocker) *DockerBackend {
	t.Helper()
	return newDockerBackendHandler(t, f)
}

// newDockerBackendHandler serves any Docker API handler over a unix socket.
func newDockerBackendHandler(t *testing.T, h http.Handler) *DockerBackend {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return NewDockerBackend(DockerConfig{SocketPath: sock})
}

func seedTask(b *DockerBackend, taskID, workerID, proxyID, netName string) *taskContainers {
	tc := &taskContainers{taskID: taskID, workerID: workerID, proxyID: proxyID, netName: netName}
	b.tasks[taskID] = tc
	return tc
}

// TestKillKeepsStateWhenContainerRemovalFails is the regression for the
// fail-open cleanup: a Docker 500 on force-removal must not clear the worker ID
// or report success, otherwise a surviving worker becomes unreachable.
func TestKillKeepsStateWhenContainerRemovalFails(t *testing.T) {
	f := &fakeDocker{execStatus: http.StatusInternalServerError, deleteCode: map[string]int{"dead-worker": http.StatusInternalServerError}}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "dead-worker", "proxy-1", "artex-task-t1")

	if err := b.Kill(context.Background(), "t1"); err == nil {
		t.Fatal("Kill reported success although the worker container could not be removed")
	}
	if tc.workerID != "dead-worker" {
		t.Fatalf("Kill cleared workerID after a failed removal: %q", tc.workerID)
	}
	if b.tasks["t1"] != tc {
		t.Fatal("Kill unpublished the task after a failed removal")
	}
}

// TestKillClearsWorkerOnlyWhenRemovalProven covers the successful fallback path.
func TestKillClearsWorkerOnlyWhenRemovalProven(t *testing.T) {
	f := &fakeDocker{execStatus: http.StatusInternalServerError}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "dead-worker", "proxy-1", "artex-task-t1")

	if err := b.Kill(context.Background(), "t1"); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if tc.workerID != "" {
		t.Fatalf("workerID not cleared after a proven removal: %q", tc.workerID)
	}
	if !f.seen("DELETE /containers/dead-worker") {
		t.Fatal("Kill never issued the force-removal")
	}
}

// TestKillTreatsAbsentWorkerAsStopped: a 404 on the kill exec means the worker
// container is already gone, which proves no process can survive it.
func TestKillTreatsAbsentWorkerAsStopped(t *testing.T) {
	f := &fakeDocker{execStatus: http.StatusNotFound}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "gone-worker", "", "")

	if err := b.Kill(context.Background(), "t1"); err != nil {
		t.Fatalf("Kill on an absent worker: %v", err)
	}
	if tc.workerID != "" {
		t.Fatalf("workerID retained for an absent worker: %q", tc.workerID)
	}
}

// TestKillUsesFreshContextAfterCancellation: the caller's cancelled request
// context must not turn the cleanup into a silent no-op.
func TestKillUsesFreshContextAfterCancellation(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "dead-worker", "", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := b.Kill(ctx, "t1"); err != nil {
		t.Fatalf("Kill with a cancelled context: %v", err)
	}
	if !f.seen("DELETE /containers/dead-worker") {
		t.Fatal("Kill skipped the removal because the caller context was cancelled")
	}
	if tc.workerID != "" {
		t.Fatalf("workerID not cleared: %q", tc.workerID)
	}
}

// TestDeleteKeepsStateWhenProxyRemovalFails: Delete must unpublish only after
// every resource is proven stopped or absent, and must keep the identifiers a
// retry needs.
func TestDeleteKeepsStateWhenProxyRemovalFails(t *testing.T) {
	f := &fakeDocker{deleteCode: map[string]int{"proxy-1": http.StatusInternalServerError}}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	if err := b.Delete(context.Background(), "t1"); err == nil {
		t.Fatal("Delete reported success although the proxy container could not be removed")
	}
	if b.tasks["t1"] != tc {
		t.Fatal("Delete unpublished the task after a failed proxy removal")
	}
	if tc.proxyID != "proxy-1" {
		t.Fatalf("Delete cleared proxyID after a failed removal: %q", tc.proxyID)
	}
	if !f.seen("DELETE /containers/proxy-1") {
		t.Fatal("Delete never attempted the proxy removal")
	}
	// The kill sequence must run before the proxy delete.
	f.mu.Lock()
	killIdx, proxyIdx := -1, -1
	for i, c := range f.calls {
		if strings.HasPrefix(c, "POST /containers/worker-1/exec") {
			killIdx = i
		}
		if c == "DELETE /containers/proxy-1" {
			proxyIdx = i
		}
	}
	f.mu.Unlock()
	if killIdx == -1 || proxyIdx == -1 || killIdx > proxyIdx {
		t.Fatalf("Delete did not kill the worker before removing the proxy: %v", f.calls)
	}
}

// TestDeleteUnpublishesOnlyAfterFullSuccess covers the happy path.
func TestDeleteUnpublishesOnlyAfterFullSuccess(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	if err := b.Delete(context.Background(), "t1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok := b.tasks["t1"]; ok {
		t.Fatal("Delete left the task in the map after full success")
	}
	if !f.seen("DELETE /containers/proxy-1") || !f.seen("DELETE /networks/artex-task-t1") {
		t.Fatalf("Delete skipped resources: %v", f.calls)
	}
}

// TestDeleteUsesFreshContextAfterCancellation: deletion from a cancelled HTTP
// request must still stop the containers.
func TestDeleteUsesFreshContextAfterCancellation(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatalf("Delete with a cancelled context: %v", err)
	}
	if _, ok := b.tasks["t1"]; ok {
		t.Fatal("Delete did not complete with a cancelled caller context")
	}
}

// TestDeleteTreatsAbsentResourcesAsSuccess: a retry after a partial cleanup
// sees 404s for the already-removed resources and must still succeed.
func TestDeleteTreatsAbsentResourcesAsSuccess(t *testing.T) {
	f := &fakeDocker{execStatus: http.StatusNotFound, deleteCode: map[string]int{
		"proxy-1": http.StatusNotFound,
	}, networkCode: http.StatusNotFound}
	b := newFakeDockerBackend(t, f)
	seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	if err := b.Delete(context.Background(), "t1"); err != nil {
		t.Fatalf("Delete on already-absent resources: %v", err)
	}
	if _, ok := b.tasks["t1"]; ok {
		t.Fatal("Delete left the task in the map after proving every resource absent")
	}
}

// TestDeleteRemovesWorkerBeforeNetwork is the regression for a delete that only
// killed the worker's processes: the worker container stayed attached to the task
// network, Docker refused to remove the network ("has active endpoints") and every
// delete failed while the worker kept running. Found by the container smoke test.
func TestDeleteRemovesWorkerBeforeNetwork(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	if err := b.Delete(context.Background(), "t1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	worker, network := -1, -1
	f.mu.Lock()
	for i, c := range f.calls {
		switch c {
		case "DELETE /containers/worker-1":
			worker = i
		case "DELETE /networks/artex-task-t1":
			network = i
		}
	}
	f.mu.Unlock()
	if worker < 0 || network < 0 || worker > network {
		t.Fatalf("worker must be removed before the network: %v", f.calls)
	}
}

// TestExecDoesNotMarkInnerTimeoutAsRunnerTimeout: artex-exec-wrap exits 124
// when it enforces timeout_ms, but the command itself can also exit 124
// (coreutils `timeout N cmd` does). Only the wrapper's own timeout can take
// timeout_ms or longer, so a 124 returned sooner is the command's exit code
// and must not be reported as the runner timing out.
func TestExecDoesNotMarkInnerTimeoutAsRunnerTimeout(t *testing.T) {
	f := &fakeDocker{execExit: 124}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil)

	res, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"timeout", "5", "curl", "https://example.test"},
		TimeoutMS: 5000,
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 124 {
		t.Fatalf("ExitCode = %d, want 124", res.ExitCode)
	}
	if res.TimedOut {
		t.Fatal("a quick exit 124 was reported as the runner timeout")
	}
}

// TestExecRemovesWorkerOnStartFailure: a failed exec must not leave the
// worker running. A process group cannot be proven stopped when the exec never
// started, so the container (PID namespace and cgroup included) is removed.
func TestExecRemovesWorkerOnStartFailure(t *testing.T) {
	f := &fakeDocker{execStart: http.StatusInternalServerError}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil)

	if _, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err == nil {
		t.Fatal("Exec reported success although the exec failed to start")
	}
	if !f.seen("DELETE /containers/worker-1") {
		t.Fatal("Exec did not remove the worker after a start failure")
	}
	if tc.workerID != "" {
		t.Fatalf("workerID kept after a proven removal: %q", tc.workerID)
	}
}

// TestExecTimeoutRemovesWorker: a runner-enforced timeout must destroy the
// worker container, because a setsid/double-fork descendant survives the
// process-group kill. The /workspace bind is kept for the next exec.
func TestExecTimeoutRemovesWorker(t *testing.T) {
	f := &fakeDocker{execExit: 124, execDelay: 150 * time.Millisecond}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil)

	res, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"sleep", "9"}, TimeoutMS: 50})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !res.TimedOut {
		t.Fatal("a 124 after timeout_ms was not reported as the runner timeout")
	}
	if !f.seen("DELETE /containers/worker-1") {
		t.Fatal("Exec did not remove the worker after a runner timeout")
	}
	if tc.workerID != "" {
		t.Fatalf("workerID kept after a proven removal: %q", tc.workerID)
	}
}

// fakeCreateConflict serves container create, inspect and delete against an
// in-memory holder so createContainer's 409 path can be exercised without a
// Docker daemon.
type fakeCreateConflict struct {
	mu      sync.Mutex
	creates int
	removes []string
	holder  *conflictHolder // nil answers 404 on inspect
}

type conflictHolder struct {
	id     string
	labels map[string]string
}

func (f *fakeCreateConflict) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
		f.creates++
		if f.creates == 1 {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte("Conflict. The container name is already in use."))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "fresh-2"})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
		if f.holder == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":     f.holder.id,
			"Config": map[string]any{"Labels": f.holder.labels},
		})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
		f.removes = append(f.removes, strings.TrimPrefix(r.URL.Path, "/containers/"))
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeCreateConflict) snapshot() (creates int, removes []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates, append([]string(nil), f.removes...)
}

func conflictProxySpec() map[string]any {
	return map[string]any{
		"Image": "artex-egress:latest",
		"Labels": map[string]string{
			LabelTask:      "t1",
			LabelComponent: ComponentProxy,
			LabelManagedBy: ManagedByRunner,
		},
		"Env": []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com"},
	}
}

// TestCreateConflictReclaimsByIDNotName: a name held by a container this
// runner owns must not fail the task. The holder is removed by its inspected
// ID (never by name, so a foreign container that takes the name between the
// inspect and the remove survives) and recreated from the current spec. A
// vanished holder needs no remove, and a foreign or other-task holder is
// refused untouched.
func TestCreateConflictReclaimsByIDNotName(t *testing.T) {
	t.Run("reclaim holder by ID and recreate", func(t *testing.T) {
		f := &fakeCreateConflict{holder: &conflictHolder{id: "holder-1", labels: map[string]string{
			LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner,
		}}}
		b := newDockerBackendHandler(t, f)
		id, err := b.createContainer(context.Background(), "artex-egress-t1", conflictProxySpec())
		if err != nil {
			t.Fatalf("createContainer: %v", err)
		}
		if id != "fresh-2" {
			t.Fatalf("id = %q, want fresh-2", id)
		}
		creates, removes := f.snapshot()
		if creates != 2 {
			t.Fatalf("creates = %d, want 2", creates)
		}
		if len(removes) != 1 || removes[0] != "holder-1" {
			t.Fatalf("removes = %v, want the holder removed by ID", removes)
		}
	})

	t.Run("vanished holder is recreated without a remove", func(t *testing.T) {
		f := &fakeCreateConflict{}
		b := newDockerBackendHandler(t, f)
		if _, err := b.createContainer(context.Background(), "artex-egress-t1", conflictProxySpec()); err != nil {
			t.Fatalf("createContainer: %v", err)
		}
		if _, removes := f.snapshot(); len(removes) != 0 {
			t.Fatalf("removes = %v, want none for a vanished holder", removes)
		}
	})

	for name, holder := range map[string]*conflictHolder{
		"foreign holder": {id: "foreign", labels: map[string]string{}},
		"other task's holder": {id: "other", labels: map[string]string{
			LabelTask: "t2", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner,
		}},
	} {
		t.Run(name+" is refused untouched", func(t *testing.T) {
			f := &fakeCreateConflict{holder: holder}
			b := newDockerBackendHandler(t, f)
			if _, err := b.createContainer(context.Background(), "artex-egress-t1", conflictProxySpec()); err == nil {
				t.Fatalf("createContainer reclaimed a %s", name)
			}
			if _, removes := f.snapshot(); len(removes) != 0 {
				t.Fatalf("removes = %v, want none", removes)
			}
		})
	}
}

// fakeRecoveredDocker is a Docker API for a runner restart: Recover finds a
// stopped worker and an old proxy; the proxy is recreated, and the recovered
// worker must be started before its first exec.
type fakeRecoveredDocker struct {
	mu            sync.Mutex
	workerStarted bool
	execStarted   bool
}

func (f *fakeRecoveredDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	labels := func(component string) map[string]string {
		return map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: component}
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
		_ = json.NewEncoder(w).Encode([]any{
			map[string]any{"Id": "proxy-old", "Labels": labels(ComponentProxy), "State": "exited"},
			map[string]any{"Id": "worker-old", "Labels": labels(ComponentWorker), "State": "exited"},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/networks":
		_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}}]`))
	case r.Method == http.MethodGet && r.URL.Path == "/networks/artex-task-t1":
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Labels": map[string]string{
			LabelManagedBy: ManagedByRunner, LabelTask: "t1",
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/networks/egress-net":
		_, _ = w.Write([]byte(`{}`))
	case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": r.URL.Query().Get("name") + "-id"})
	case r.Method == http.MethodPost && r.URL.Path == "/containers/worker-old/exec":
		if !f.workerStarted {
			http.Error(w, "worker is not running", http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodPost && r.URL.Path == "/containers/worker-old/start":
		f.workerStarted = true
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/logs"):
		_, _ = w.Write(dockerLogFrame(2, EgressProxyReadyMark+"\n"))
	case r.Method == http.MethodPost && r.URL.Path == "/exec/exec-1/start":
		f.execStarted = true
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && r.URL.Path == "/exec/exec-1/json":
		_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
	case r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// TestRecoveredWorkerIsStarted: Recover records a worker ID but not the scope,
// so the first exec after a runner restart reconciles the proxy and must start
// the tracked worker before reusing it. A stopped container answers 409.
func TestRecoveredWorkerIsStarted(t *testing.T) {
	f := &fakeRecoveredDocker{}
	b := newDockerBackendHandler(t, f)
	if n, err := b.Recover(context.Background()); err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v, want 1 task", n, err)
	}
	res, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	if err != nil {
		t.Fatalf("Exec after recovery: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0", res.ExitCode)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.workerStarted {
		t.Fatal("the recovered worker was reused without being started")
	}
	if !f.execStarted {
		t.Fatal("the exec never started")
	}
}

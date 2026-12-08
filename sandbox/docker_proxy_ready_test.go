package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeEgressDocker is a minimal Docker Engine API stub for the proxy readiness
// path. logText is consumed one entry per GET .../logs call (the last entry
// repeats), which lets a test make the proxy log its ready mark after N polls.
type fakeEgressDocker struct {
	mu       sync.Mutex
	calls    []string
	logText  []string
	logCalls int
}

func (f *fakeEgressDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+p)
	f.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && p == "/networks":
		_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}}]`))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodPost && p == "/networks/create":
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/connect"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && p == "/containers/create":
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": r.URL.Query().Get("name") + "-id"})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && strings.HasSuffix(p, "/logs"):
		f.mu.Lock()
		idx := f.logCalls
		if idx >= len(f.logText) {
			idx = len(f.logText) - 1
		}
		f.logCalls++
		f.mu.Unlock()
		if idx >= 0 && f.logText[idx] != "" {
			_, _ = w.Write(dockerLogFrame(2, f.logText[idx]))
		}
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeEgressDocker) seen(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (f *fakeEgressDocker) logReads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logCalls
}

// dockerLogFrame builds one Docker multiplexed stream frame (type 2 = stderr,
// which is where log.Printf writes).
func dockerLogFrame(stream byte, text string) []byte {
	frame := make([]byte, 8+len(text))
	frame[0] = stream
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(text)))
	copy(frame[8:], text)
	return frame
}

func newEgressReadyBackend(t *testing.T, f *fakeEgressDocker) *DockerBackend {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     t.TempDir(),
		HostWorkspaceRoot: "/host/tasks",
		AuditRoot:         t.TempDir(),
		HostAuditRoot:     "/host/audit",
	})
}

// TestEnsureTaskWaitsForProxyReady is the regression for the 000 race: a
// recreated proxy is not handed to the worker until it has logged that both
// listeners are bound.
func TestEnsureTaskWaitsForProxyReady(t *testing.T) {
	f := &fakeEgressDocker{logText: []string{"", "", EgressProxyReadyMark + " task=t1"}}
	b := newEgressReadyBackend(t, f)

	tc, err := b.ensureTask(context.Background(), "t1", []string{"example.test"}, nil)
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	if tc.proxyID != "artex-egress-t1-id" {
		t.Fatalf("proxy id = %q", tc.proxyID)
	}
	if got := f.logReads(); got < 3 {
		t.Fatalf("ensureTask returned after %d log reads; it must keep waiting for the ready mark", got)
	}

	// The ready check must happen before the worker container is started.
	f.mu.Lock()
	defer f.mu.Unlock()
	logsIdx, workerIdx := -1, -1
	for i, c := range f.calls {
		if strings.HasPrefix(c, "GET /containers/artex-egress-t1-id/logs") {
			logsIdx = i
		}
		if c == "POST /containers/artex-worker-t1-id/start" {
			workerIdx = i
		}
	}
	if logsIdx < 0 || workerIdx < 0 || logsIdx > workerIdx {
		t.Fatalf("proxy readiness was not checked before the worker started: %v", f.calls)
	}
}

// TestEnsureTaskProxyNotReadyTimesOut: a proxy that never logs the mark fails
// with a clear error instead of handing a dead proxy to the worker.
func TestEnsureTaskProxyNotReadyTimesOut(t *testing.T) {
	old := egressProxyReadyTimeout
	egressProxyReadyTimeout = 200 * time.Millisecond
	t.Cleanup(func() { egressProxyReadyTimeout = old })

	f := &fakeEgressDocker{}
	b := newEgressReadyBackend(t, f)

	_, err := b.ensureTask(context.Background(), "t1", nil, nil)
	if err == nil {
		t.Fatal("ensureTask accepted a proxy that never became ready")
	}
	if !strings.Contains(err.Error(), "egress proxy not ready") {
		t.Fatalf("error %q does not name the readiness failure", err)
	}
	if f.seen("POST /containers/artex-worker-t1-id/start") {
		t.Fatal("worker was started even though the proxy never became ready")
	}
}

// TestEnsureTaskReuseDoesNotWaitForProxy: the unchanged-scope path reuses
// running containers and must not pay the readiness wait.
func TestEnsureTaskReuseDoesNotWaitForProxy(t *testing.T) {
	f := &fakeEgressDocker{logText: []string{EgressProxyReadyMark}}
	b := newEgressReadyBackend(t, f)
	b.tasks["t1"] = &taskContainers{
		taskID:    "t1",
		workerID:  "worker-1",
		proxyID:   "proxy-1",
		netName:   "artex-task-t1",
		scopeHash: scopeFingerprint(nil, nil),
	}

	tc, err := b.ensureTask(context.Background(), "t1", nil, nil)
	if err != nil {
		t.Fatalf("ensureTask reuse: %v", err)
	}
	if tc.proxyID != "proxy-1" {
		t.Fatalf("reuse recreated the proxy: %q", tc.proxyID)
	}
	if got := f.logReads(); got != 0 {
		t.Fatalf("reuse path read the proxy log %d times, want 0", got)
	}
	if f.seen("POST /containers/create") {
		t.Fatal("reuse path created containers")
	}
}

// TestEnsureTaskLegacyProxyImageStillStarts: a runner rebuilt before the
// egress-proxy image must not break every task. A proxy that printed its
// startup line but predates the ready mark is accepted after the wait.
func TestEnsureTaskLegacyProxyImageStillStarts(t *testing.T) {
	old := egressProxyReadyTimeout
	egressProxyReadyTimeout = 200 * time.Millisecond
	t.Cleanup(func() { egressProxyReadyTimeout = old })

	f := &fakeEgressDocker{logText: []string{"[egress-proxy] task=t1 http=:8080 socks5=:1080 domains=0 cidrs=0"}}
	b := newEgressReadyBackend(t, f)

	if _, err := b.ensureTask(context.Background(), "t1", nil, nil); err != nil {
		t.Fatalf("legacy proxy image rejected: %v", err)
	}
	if !f.seen("POST /containers/artex-worker-t1-id/start") {
		t.Fatal("worker was not started for a legacy proxy image")
	}
}

// TestEnsureTaskFailedProxyIsNotLegacy: a proxy whose log shows the fatal line
// is dead, not old; it must still fail the readiness wait.
func TestEnsureTaskFailedProxyIsNotLegacy(t *testing.T) {
	old := egressProxyReadyTimeout
	egressProxyReadyTimeout = 200 * time.Millisecond
	t.Cleanup(func() { egressProxyReadyTimeout = old })

	f := &fakeEgressDocker{logText: []string{"[egress-proxy] task=t1 http=:8080\n[egress-proxy] failed: listen http proxy :8080: address in use"}}
	b := newEgressReadyBackend(t, f)

	_, err := b.ensureTask(context.Background(), "t1", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "egress proxy not ready") {
		t.Fatalf("dead proxy accepted or unclear error: %v", err)
	}
}

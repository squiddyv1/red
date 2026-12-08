package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateEnvRejectsForbiddenPatternsAndOversizedValues(t *testing.T) {
	forbidden := []string{
		"ARTEX_PG_DSN", "ARTEX_RUNNER_TOKEN", "artex_secret",
		"OPENAI_API_KEY", "JWT_KEY", "AUTH_TOKEN", "DB_PASSWORD", "CLIENT_SECRET",
		"PGHOST", "PGPASSWORD", "PGUSER",
		"AWS_ACCESS_KEY_ID", "GCP_PROJECT", "AZURE_CLIENT_ID",
	}
	for _, name := range forbidden {
		if err := ValidateEnv(map[string]string{name: "val"}); !errors.Is(err, ErrBadRequest) {
			t.Errorf("ValidateEnv(%q) = %v, want ErrBadRequest", name, err)
		}
	}
	if err := ValidateEnv(map[string]string{"FOO": strings.Repeat("a", MaxEnvValueBytes+1)}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("oversized env value error = %v, want ErrBadRequest", err)
	}
	if err := ValidateEnv(map[string]string{"FOO": "bar", "HTTP_USER_AGENT": "ok"}); err != nil {
		t.Fatalf("valid env rejected: %v", err)
	}
	if err := ValidateEnv(map[string]string{"BAD-NAME": "x"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("invalid name error = %v, want ErrBadRequest", err)
	}
	if err := ValidateEnv(map[string]string{"FOO": "a\x00b"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("NUL value error = %v, want ErrBadRequest", err)
	}
}

func TestValidateExecRequestWorkdirAndArgv(t *testing.T) {
	const taskID = "7"
	valid := []string{
		"/workspace",
		"/workspace/i1",
		"/workspace/a/../b",
		"/app/data/tasks/7",
		"/app/data/tasks/7/i3",
		"/app/data/tasks/7/a/../b",
	}
	for _, wd := range valid {
		req := ExecRequest{Argv: []string{"id"}, Workdir: wd}
		if err := ValidateExecRequest(&req, taskID, DefaultPanelTasksRoot); err != nil {
			t.Errorf("workdir %q rejected: %v", wd, err)
		}
	}
	invalid := []string{
		"/",
		"/etc",
		"/workspace/../etc",
		"/workspaces/x",
		"/app/data/tasks",    // the tasks root itself
		"/app/data/tasks/8",  // another task's panel directory
		"/app/data/tasks/70", // prefix, not a directory boundary
		"/app/data/tasks/7/../8",
		"/app/data/tasks/7x",
	}
	for _, wd := range invalid {
		req := ExecRequest{Argv: []string{"id"}, Workdir: wd}
		if err := ValidateExecRequest(&req, taskID, DefaultPanelTasksRoot); !errors.Is(err, ErrBadRequest) {
			t.Errorf("workdir %q accepted (%v), want ErrBadRequest", wd, err)
		}
	}
	// A custom panel root moves the allowed task path with it.
	req := ExecRequest{Argv: []string{"id"}, Workdir: "/srv/panel/7/x"}
	if err := ValidateExecRequest(&req, taskID, "/srv/panel"); err != nil {
		t.Errorf("custom panel workdir rejected: %v", err)
	}
	req = ExecRequest{Argv: []string{"id"}, Workdir: "/app/data/tasks/7/x"}
	if err := ValidateExecRequest(&req, taskID, "/srv/panel"); !errors.Is(err, ErrBadRequest) {
		t.Errorf("stale panel root accepted (%v), want ErrBadRequest", err)
	}
	// An unsafe configured root never grants a panel path.
	req = ExecRequest{Argv: []string{"id"}, Workdir: "/etc/7/x"}
	if err := ValidateExecRequest(&req, taskID, "/etc"); !errors.Is(err, ErrBadRequest) {
		t.Errorf("unsafe panel root accepted (%v), want ErrBadRequest", err)
	}
	if err := ValidateExecRequest(&ExecRequest{Argv: nil}, taskID, DefaultPanelTasksRoot); !errors.Is(err, ErrBadRequest) {
		t.Fatal("empty argv accepted")
	}
	if err := ValidateExecRequest(&ExecRequest{Argv: []string{"a\x00b"}}, taskID, DefaultPanelTasksRoot); !errors.Is(err, ErrBadRequest) {
		t.Fatal("NUL argv accepted")
	}
	req = ExecRequest{Argv: []string{"id"}, TimeoutMS: 0}
	if err := ValidateExecRequest(&req, taskID, DefaultPanelTasksRoot); err != nil || req.TimeoutMS != DefaultTimeoutMS {
		t.Fatalf("default timeout = %d err=%v", req.TimeoutMS, err)
	}
	if err := ValidateExecRequest(&ExecRequest{Argv: []string{"id"}, TimeoutMS: MaxTimeoutMS + 1}, taskID, DefaultPanelTasksRoot); !errors.Is(err, ErrBadRequest) {
		t.Fatal("oversized timeout accepted")
	}
	if err := ValidateTaskID("8f2a-1"); err != nil {
		t.Fatalf("valid task id rejected: %v", err)
	}
	for _, bad := range []string{"", "..", "a..b", "/abs", "a/b", strings.Repeat("x", 65)} {
		if err := ValidateTaskID(bad); !errors.Is(err, ErrBadRequest) {
			t.Errorf("task id %q accepted (%v)", bad, err)
		}
	}
}

func TestValidatePanelTasksRoot(t *testing.T) {
	for _, ok := range []string{"/app/data/tasks", "/srv/panel-tasks", "/var/lib/artex/data/tasks", "/mnt/tasks"} {
		if err := ValidatePanelTasksRoot(ok); err != nil {
			t.Errorf("root %q rejected: %v", ok, err)
		}
	}
	bad := map[string]string{
		"empty":       "",
		"relative":    "app/data/tasks",
		"not clean":   "/app/data/tasks/",
		"dot segment": "/app/data/./tasks",
		"root":        "/",
		"proc":        "/proc",
		"proc child":  "/proc/1",
		"sys":         "/sys/fs",
		"dev":         "/dev",
		"etc":         "/etc",
		"etc child":   "/etc/artex",
		"usr":         "/usr/local/tasks",
		"bin":         "/bin",
		"sbin":        "/sbin",
		"lib":         "/lib",
		"lib child":   "/lib/modules",
	}
	for name, root := range bad {
		if err := ValidatePanelTasksRoot(root); err == nil {
			t.Errorf("%s: root %q accepted, want an error", name, root)
		}
	}
	// Only a path component boundary matters: /etc-artex is not under /etc.
	if err := ValidatePanelTasksRoot("/etc-artex"); err != nil {
		t.Errorf("/etc-artex rejected: %v", err)
	}
	if _, err := NewRunnerServer("tok", "v", "/etc/tasks", newFakeBackend()); err == nil {
		t.Fatal("runner accepted an unsafe panel tasks root")
	}
}

func TestFilterPanelEnvDropsSecretsAndProxyOverrides(t *testing.T) {
	got := FilterPanelEnv([]string{
		"FOO=bar",
		"ARTEX_SECRET_KEY=leak",
		"OPENAI_API_KEY=leak",
		"HTTP_PROXY=http://panel-proxy:8080",
		"HOME=/root",
		"BAD-NAME=x",
		"AWS_ACCESS_KEY_ID=leak",
	})
	if len(got) != 1 || got["FOO"] != "bar" {
		t.Fatalf("FilterPanelEnv = %v, want only FOO=bar", got)
	}
}

type fakeBackend struct {
	mu          sync.Mutex
	pingErr     error
	workers     map[string]bool
	killed      []string
	deleted     []string
	lastExecReq ExecRequest
}

func newFakeBackend() *fakeBackend { return &fakeBackend{workers: map[string]bool{}} }

func (f *fakeBackend) Ping(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pingErr
}
func (f *fakeBackend) Recover(context.Context) (int, error) { return 0, nil }
func (f *fakeBackend) WorkerCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.workers)
}
func (f *fakeBackend) Exec(_ context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pingErr != nil {
		return ExecResponse{}, fmt.Errorf("%w: %v", ErrDockerUnavailable, f.pingErr)
	}
	f.workers[taskID] = true
	f.lastExecReq = req
	return ExecResponse{ExitCode: 0, Stdout: "ran:" + strings.Join(req.Argv, " "), DurationMS: 5}, nil
}
func (f *fakeBackend) Kill(_ context.Context, taskID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.workers[taskID] {
		return fmt.Errorf("%w: %s", ErrNotFound, taskID)
	}
	f.killed = append(f.killed, taskID)
	return nil
}
func (f *fakeBackend) Delete(_ context.Context, taskID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.workers[taskID] {
		return fmt.Errorf("%w: %s", ErrNotFound, taskID)
	}
	delete(f.workers, taskID)
	f.deleted = append(f.deleted, taskID)
	return nil
}

func TestRunnerHTTPAuthAndEndpoints(t *testing.T) {
	fb := newFakeBackend()
	rs, err := NewRunnerServer("super-runner-tok", "test-v1", DefaultPanelTasksRoot, fb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()

	// No or wrong token -> 401 on every route, health included.
	if _, err := NewClient(srv.URL, "wrong").Health(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("health with wrong token: %v, want ErrUnauthorized", err)
	}
	if _, err := NewClient(srv.URL, "").Health(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("health without token: %v, want ErrUnauthorized", err)
	}

	cl := NewClient(srv.URL, "super-runner-tok")
	h, err := cl.Health(context.Background())
	if err != nil || !h.OK || !h.Docker || h.Version != "test-v1" || h.Workers != 0 {
		t.Fatalf("health = %+v err=%v", h, err)
	}

	// A forbidden env variable is a 400, not a silent drop.
	if _, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv: []string{"id"},
		Env:  map[string]string{"AWS_SECRET_ACCESS_KEY": "nope"},
	}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("forbidden env err = %v, want ErrBadRequest", err)
	}
	// A workdir outside /workspace is a 400 too.
	if _, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv:    []string{"id"},
		Workdir: "/etc",
	}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("outside workdir err = %v, want ErrBadRequest", err)
	}
	// Another task's panel directory is never accepted.
	if _, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv:    []string{"id"},
		Workdir: DefaultPanelTasksRoot + "/43",
	}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("cross-task panel workdir err = %v, want ErrBadRequest", err)
	}
	// This task's panel path is accepted and preserves pwd.
	panelWD := DefaultPanelTasksRoot + "/42/i3"
	if _, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv:    []string{"pwd"},
		Workdir: panelWD,
	}); err != nil {
		t.Fatalf("panel workdir rejected: %v", err)
	}
	fb.mu.Lock()
	gotPanelWD := fb.lastExecReq.Workdir
	fb.mu.Unlock()
	if gotPanelWD != panelWD {
		t.Fatalf("panel workdir = %q, want %q", gotPanelWD, panelWD)
	}

	res, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv: []string{"bash", "-c", "id"},
		Env:  map[string]string{"FOO": "bar"},
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "bash -c id") {
		t.Fatalf("exec = %+v err=%v", res, err)
	}
	if got := fb.lastExecReq.Workdir; got != "/workspace" {
		t.Fatalf("default workdir normalized to %q, want /workspace", got)
	}

	if _, err := cl.Kill(context.Background(), "999"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("kill unknown = %v, want ErrNotFound", err)
	}
	if kr, err := cl.Kill(context.Background(), "42"); err != nil || !kr.Killed {
		t.Fatalf("kill 42 = %+v err=%v", kr, err)
	}
	if dr, err := cl.Delete(context.Background(), "42"); err != nil || !dr.Deleted {
		t.Fatalf("delete 42 = %+v err=%v", dr, err)
	}
	if _, err := cl.Delete(context.Background(), "42"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete 42 again = %v, want ErrNotFound", err)
	}

	fb.mu.Lock()
	fb.pingErr = errors.New("socket closed")
	fb.mu.Unlock()
	if _, err := cl.Health(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("health when docker down = %v, want ErrDockerUnavailable (409)", err)
	}
}

func TestRunnerRefusesEmptyToken(t *testing.T) {
	if _, err := NewRunnerServer("  ", "v", DefaultPanelTasksRoot, newFakeBackend()); err == nil {
		t.Fatal("runner started with an empty token")
	}
}

func TestEgressPolicyAndProxyAllowDenyAndDNSPinning(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	var stdoutBuf bytes.Buffer
	logger := NewEgressLogger("task-7", logFile, &stdoutBuf)
	defer logger.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-allowed-target")
	}))
	defer targetSrv.Close()
	tu, _ := url.Parse(targetSrv.URL)
	_, portStr, _ := net.SplitHostPort(tu.Host)

	// Domain allowlist only: metadata, RFC1918, IPv6 and rebinding are denied.
	polStrict, err := NewEgressPolicy("task-7", []string{"allowed.example"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	polStrict.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "rebind.allowed.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "ipv6.allowed.example":
			return []netip.Addr{netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")}, nil
		case "ok.allowed.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}
	for _, h := range []string{
		"169.254.169.254", "fd00:ec2::254", "168.63.129.16", "100.100.100.200",
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"evil.example", "rebind.allowed.example", "ipv6.allowed.example",
	} {
		if _, err := polStrict.ResolveAndCheck(context.Background(), h); err == nil {
			t.Errorf("host %q was unexpectedly allowed", h)
		}
	}
	if ip, err := polStrict.ResolveAndCheck(context.Background(), "ok.allowed.example"); err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("ok.allowed.example = %v %v, want 93.184.216.34", ip, err)
	}

	// Explicit 127.0.0.1/32 lets a live HTTP and SOCKS5 proxy test run locally.
	polLive, err := NewEgressPolicy("task-7", []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	polLive.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "app.target.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}

	ep := NewEgressProxy(polLive)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	go func() { _ = ep.httpServer.Serve(httpLn) }()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() { _ = ep.ServeSOCKS5(ctx, socksLn) }()

	proxyURL, _ := url.Parse("http://" + httpLn.Addr().String())
	httpCl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	resp, err := httpCl.Get("http://app.target.test:" + portStr + "/")
	if err != nil {
		t.Fatalf("allowed HTTP via proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello-allowed-target" {
		t.Fatalf("HTTP proxy response = %d %q", resp.StatusCode, body)
	}

	resp2, err := httpCl.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatalf("denied metadata HTTP call err: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("metadata HTTP status = %d, want 403", resp2.StatusCode)
	}

	sc, err := net.DialTimeout("tcp", socksLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sc, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greet = %x err=%v", greet, err)
	}
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254, 0, 80})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sc, rep); err != nil || rep[1] != 0x02 {
		t.Fatalf("socks5 metadata reply = %x err=%v, want rep=0x02 (denied)", rep, err)
	}

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawLog), `"decision":"allow"`) || !strings.Contains(string(rawLog), `"decision":"deny"`) {
		t.Fatalf("egress.jsonl missing allow/deny records:\n%s", rawLog)
	}
}

// TestNAT64EmbeddedIPv4Denied: no scope may open the NAT64 form of a
// default-denied IPv4 address (RFC 6052), even a scope as wide as ::/0.
func TestNAT64EmbeddedIPv4Denied(t *testing.T) {
	p, err := NewEgressPolicy("nat64", nil, []string{"::/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, h := range []string{
		"64:ff9b::7f00:1",    // 127.0.0.1
		"64:ff9b::127.0.0.1", // same, dotted
		"64:ff9b::a00:1",     // 10.0.0.1
		"64:ff9b::ac10:1",    // 172.16.0.1
		"64:ff9b::c0a8:101",  // 192.168.1.1
		"64:ff9b::6440:1",    // 100.64.0.1, CGNAT
		"64:ff9b::a9fe:a9fe", // 169.254.169.254
		"64:ff9b::a83f:8110", // 168.63.129.16
		"64:ff9b::6464:64c8", // 100.100.100.200
		"64:ff9b::e000:1",    // 224.0.0.1
	} {
		if _, err := p.ResolveAndCheck(ctx, h); err == nil {
			t.Errorf("ResolveAndCheck(%s) allowed, want denied", h)
		}
		if err := p.CheckURL(ctx, "http://["+h+"]:8080/"); err == nil {
			t.Errorf("CheckURL(%s) allowed, want denied", h)
		}
	}
	for _, h := range []string{"64:ff9b::cb00:710a", "2001:db8::1"} {
		if _, err := p.ResolveAndCheck(ctx, h); err != nil {
			t.Errorf("ResolveAndCheck(%s) = %v, want allowed", h, err)
		}
		if err := p.CheckURL(ctx, "http://["+h+"]:8080/"); err != nil {
			t.Errorf("CheckURL(%s) = %v, want allowed", h, err)
		}
	}
	// DialPinned must never reach the dialer with a refused NAT64 address.
	var dialled []string
	p.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		c, s := net.Pipe()
		_ = s.Close()
		return c, nil
	}
	for _, h := range []string{"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe"} {
		if _, _, err := p.DialPinned(ctx, h, 443, "test"); err == nil {
			t.Errorf("DialPinned(%s) allowed, want denied", h)
		}
	}
	if len(dialled) != 0 {
		t.Fatalf("dialled %v, want nothing", dialled)
	}
}

func TestCheckURLAllowsOnlyApprovedTargets(t *testing.T) {
	pol, err := NewEgressPolicy("t", []string{"example.test"}, []string{"203.0.113.10/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "example.test" || host == "sub.example.test" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	for _, u := range []string{
		"https://example.test/",
		"https://sub.example.test/a",
		"http://203.0.113.10/",
	} {
		if err := pol.CheckURL(context.Background(), u); err != nil {
			t.Errorf("%s rejected: %v", u, err)
		}
	}
	for _, u := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8787/",
		"http://10.0.0.1/",
		"https://evil.invalid/",
		"file:///etc/passwd",
		"ftp://example.test/",
	} {
		if err := pol.CheckURL(context.Background(), u); err == nil {
			t.Errorf("%s was allowed", u)
		}
	}
}

// Permits answers "is this target already inside the approved scope?" without
// DNS: literal IPs need an approved CIDR, names need an approved suffix.
func TestEgressPolicyPermits(t *testing.T) {
	pol, err := NewEgressPolicy("t", []string{"example.test"}, []string{"10.1.0.0/16", "203.0.113.9"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"10.1.2.3", "203.0.113.9", "example.test", "sub.example.test", "SUB.Example.Test."}
	blocked := []string{"10.2.0.1", "203.0.113.10", "other.test", "notexample.test", ""}
	for _, host := range allowed {
		if !pol.Permits(host) {
			t.Errorf("Permits(%q) = false, want true", host)
		}
	}
	for _, host := range blocked {
		if pol.Permits(host) {
			t.Errorf("Permits(%q) = true, want false", host)
		}
	}
}

// ScopeDeniedHosts reads both denial texts emitted by the policy, with or
// without the operator hint that follows.
func TestScopeDeniedHosts(t *testing.T) {
	pol, err := NewEgressPolicy("t", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, domainErr := pol.ResolveAndCheck(context.Background(), "api.example.test")
	if domainErr == nil {
		t.Fatal("expected a domain denial")
	}
	_, ipErr := pol.ResolveAndCheck(context.Background(), "10.200.5.2")
	if ipErr == nil {
		t.Fatal("expected an IP denial")
	}
	for _, tc := range []struct {
		text string
		want []string
	}{
		{domainErr.Error(), []string{"api.example.test"}},
		{ipErr.Error(), []string{"10.200.5.2"}},
		{"plain command output", nil},
	} {
		got := ScopeDeniedHosts(tc.text)
		if len(got) != len(tc.want) {
			t.Fatalf("ScopeDeniedHosts(%q) = %v, want %v", tc.text, got, tc.want)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("ScopeDeniedHosts(%q) = %v, want %v", tc.text, got, tc.want)
			}
		}
	}
}

func TestDemuxDockerStreamCapsAt1MiB(t *testing.T) {
	var raw bytes.Buffer
	writeFrame := func(stream byte, data []byte) {
		hdr := make([]byte, 8)
		hdr[0] = stream
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(data)))
		raw.Write(hdr)
		raw.Write(data)
	}
	writeFrame(1, bytes.Repeat([]byte("A"), MaxOutputBytes+128))
	writeFrame(2, []byte("err-line"))
	out, errOut, trunc, err := demuxDockerStream(&raw, MaxOutputBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !trunc || len(out) != MaxOutputBytes || errOut != "err-line" {
		t.Fatalf("demux: len(out)=%d err=%q trunc=%v", len(out), errOut, trunc)
	}
}

// TestComposeSandboxConfigBoundary pins the deployment boundary: the panel has
// no Docker socket, the runner has the only one and lives on the internal
// runner-net, and the panel defaults to required mode.
func TestComposeSandboxConfigBoundary(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not available")
	}
	cmd := exec.Command("docker", "compose", "-f", "../docker-compose.yml", "config", "--format", "json")
	cmd.Env = append(os.Environ(), "POSTGRES_PASSWORD=test", "ARTEX_RUNNER_TOKEN=testtoken")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config failed: %v\n%s", err, out)
	}
	var cfg struct {
		Networks map[string]struct {
			Internal bool `json:"internal"`
		} `json:"networks"`
		Services map[string]struct {
			Networks    map[string]any    `json:"networks"`
			Volumes     []map[string]any  `json:"volumes"`
			Environment map[string]string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("unmarshal compose json: %v", err)
	}
	if rn, ok := cfg.Networks["runner-net"]; !ok || !rn.Internal {
		t.Fatalf("runner-net must be internal: true, got %+v", cfg.Networks)
	}
	artexSvc := cfg.Services["artex"]
	runnerSvc := cfg.Services["artex-runner"]
	for _, v := range artexSvc.Volumes {
		if src, _ := v["source"].(string); strings.Contains(src, "docker.sock") {
			t.Fatalf("the panel must never mount docker.sock: %+v", v)
		}
	}
	if artexSvc.Environment["ARTEX_SANDBOX"] != "required" {
		t.Fatalf("artex ARTEX_SANDBOX = %q, want required", artexSvc.Environment["ARTEX_SANDBOX"])
	}
	hasSock := false
	for _, v := range runnerSvc.Volumes {
		if src, _ := v["source"].(string); src == "/var/run/docker.sock" {
			hasSock = true
		}
	}
	if !hasSock {
		t.Fatalf("artex-runner must mount /var/run/docker.sock, got %+v", runnerSvc.Volumes)
	}
	if _, onRunnerNet := runnerSvc.Networks["runner-net"]; len(runnerSvc.Networks) != 1 || !onRunnerNet {
		t.Fatalf("artex-runner must attach ONLY to runner-net, got %+v", runnerSvc.Networks)
	}
	// The worker mirrors each task at the panel path, so the runner must be told
	// where that root is (compose default matches the panel's tasks dir).
	if got := runnerSvc.Environment["ARTEX_PANEL_TASKS_DIR"]; got != DefaultPanelTasksRoot {
		t.Fatalf("artex-runner ARTEX_PANEL_TASKS_DIR = %q, want %q", got, DefaultPanelTasksRoot)
	}
}

// TestDockerBackendRejectsUnsafeExistingNetwork verifies ensureNetwork fails
// closed when a pre-existing artex-task-<id> network is not internal or lacks
// runner-owned labels.
func TestDockerBackendRejectsUnsafeExistingNetwork(t *testing.T) {
	cases := []struct {
		name     string
		internal bool
		labels   map[string]string
		wantErr  bool
	}{
		{"non_internal_rejected", false, map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1"}, true},
		{"missing_runner_labels_rejected", true, map[string]string{}, true},
		{"wrong_task_label_rejected", true, map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "other"}, true},
		{"valid_internal_runner_network_accepted", true, map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "docker.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/") {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"Name":     "artex-task-t1",
						"Internal": tc.internal,
						"Labels":   tc.labels,
					})
					return
				}
				w.WriteHeader(http.StatusNotFound)
			})}
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

			b := NewDockerBackend(DockerConfig{SocketPath: sock})
			err = b.ensureNetwork(context.Background(), "artex-task-t1", true, "t1")
			if tc.wantErr && err == nil {
				t.Fatalf("expected an error for %s", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil for %s, got %v", tc.name, err)
			}
		})
	}
}

// TestDockerBackendRecreatesDeadWorker verifies that a cached worker whose start
// fails is removed and recreated instead of returning the stale ID.
func TestDockerBackendRecreatesDeadWorker(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var workerCreates atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Labels":   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "tdead"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
		case r.Method == http.MethodPost && p == "/containers/dead-worker/start":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("no such container"))
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && p == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-worker-") {
				n := workerCreates.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("fresh-worker-%d", n)})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	ws := t.TempDir()
	au := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		AuditRoot:         au,
		HostAuditRoot:     au,
	})
	b.tasks["tdead"] = &taskContainers{
		taskID:    "tdead",
		workerID:  "dead-worker",
		proxyID:   "live-proxy",
		netName:   "artex-task-tdead",
		scopeHash: scopeFingerprint(nil, nil),
	}

	tc, err := b.ensureTask(context.Background(), "tdead", nil, nil)
	if err != nil {
		t.Fatalf("ensureTask failed: %v", err)
	}
	if tc.workerID != "fresh-worker-1" {
		t.Fatalf("worker = %q, want fresh-worker-1", tc.workerID)
	}
	if workerCreates.Load() != 1 {
		t.Fatalf("worker create calls = %d, want 1", workerCreates.Load())
	}
}

// TestWorkerContainerMountsPanelTaskPath proves the worker binds the task
// directory at both /workspace and its panel path, and starts in the panel
// path, while keeping the read-only rootfs. Docker creates a missing bind
// target before it remounts the rootfs read-only, so no image change is needed.
func TestWorkerContainerMountsPanelTaskPath(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	type workerCreate struct {
		WorkingDir string `json:"WorkingDir"`
		HostConfig struct {
			ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
			Binds          []string `json:"Binds"`
		} `json:"HostConfig"`
	}
	var mu sync.Mutex
	var worker workerCreate
	var sawWorker bool
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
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
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-worker-") {
				var spec workerCreate
				if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				worker, sawWorker = spec, true
				mu.Unlock()
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": name + "-id"})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/logs"):
			_, _ = w.Write(dockerLogFrame(2, EgressProxyReadyMark+"\n"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     t.TempDir(),
		HostWorkspaceRoot: "/host/tasks",
		PanelTasksRoot:    "/srv/panel-tasks",
		AuditRoot:         t.TempDir(),
		HostAuditRoot:     "/host/audit",
	})
	if _, err := b.ensureTask(context.Background(), "7", nil, nil); err != nil {
		t.Fatalf("ensureTask failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawWorker {
		t.Fatal("worker container was never created")
	}
	const (
		hostDir  = "/host/tasks/7"
		panelDir = "/srv/panel-tasks/7"
	)
	if worker.WorkingDir != panelDir {
		t.Fatalf("worker WorkingDir = %q, want the panel path %q", worker.WorkingDir, panelDir)
	}
	if !worker.HostConfig.ReadonlyRootfs {
		t.Fatal("worker lost ReadonlyRootfs")
	}
	wantBinds := map[string]bool{
		hostDir + ":/workspace:rw":       true,
		hostDir + ":" + panelDir + ":rw": true,
	}
	if len(worker.HostConfig.Binds) != len(wantBinds) {
		t.Fatalf("worker binds = %v, want both /workspace and the panel path", worker.HostConfig.Binds)
	}
	for _, bind := range worker.HostConfig.Binds {
		if !wantBinds[bind] {
			t.Errorf("unexpected worker bind %q", bind)
		}
	}
}

// TestEnsureTaskRejectsUnsafePanelTasksRoot fails closed before it touches
// Docker: a bad root must never be turned into a bind destination.
func TestEnsureTaskRejectsUnsafePanelTasksRoot(t *testing.T) {
	b := NewDockerBackend(DockerConfig{
		SocketPath:     filepath.Join(t.TempDir(), "missing.sock"),
		PanelTasksRoot: "/etc/tasks",
	})
	if _, err := b.ensureTask(context.Background(), "7", nil, nil); err == nil {
		t.Fatal("ensureTask accepted an unsafe panel tasks root")
	}
}

// Permits checks only the approved scope, without resolving DNS: a domain must
// match a suffix and an IP must be inside an approved CIDR. A nil policy permits
// nothing, so callers fail closed.
func TestEgressPolicyPermitsMatchesApprovedScopeOnly(t *testing.T) {
	policy, err := NewEgressPolicy("1", []string{"dvwa.lab"}, []string{"10.20.30.40"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]bool{
		"dvwa.lab":     true,
		"app.dvwa.lab": true,
		"other.lab":    false,
		"10.20.30.40":  true,
		"10.20.30.41":  false,
		"":             false,
	} {
		if got := policy.Permits(value); got != want {
			t.Fatalf("Permits(%q) = %v, want %v", value, got, want)
		}
	}
	var absent *EgressPolicy
	if absent.Permits("dvwa.lab") {
		t.Fatal("a nil policy must permit nothing")
	}
}

// TestDockerBackendWorkerPythonBytecodeEnv pins the worker env and tmpfs that
// keep Python from loading a __pycache__ or a user-site .pth shipped in the
// workspace, and the writable pycache subtrees that py_compile still needs.
func TestDockerBackendWorkerPythonBytecodeEnv(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	type workerCreate struct {
		Env        []string `json:"Env"`
		HostConfig struct {
			Tmpfs map[string]string `json:"Tmpfs"`
		} `json:"HostConfig"`
	}
	var mu sync.Mutex
	var worker workerCreate
	var sawWorker bool
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}}]`))
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && p == "/networks/create":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/connect"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/logs"):
			_, _ = w.Write(dockerLogFrame(2, EgressProxyReadyMark+"\n"))
		case r.Method == http.MethodPost && p == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-worker-") {
				var spec workerCreate
				if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				worker, sawWorker = spec, true
				mu.Unlock()
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": name + "-id"})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     t.TempDir(),
		HostWorkspaceRoot: "/host/tasks",
		PanelTasksRoot:    "/srv/panel-tasks",
		AuditRoot:         t.TempDir(),
		HostAuditRoot:     "/host/audit",
	})
	if _, err := b.ensureTask(context.Background(), "tpy", nil, nil); err != nil {
		t.Fatalf("ensureTask failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawWorker {
		t.Fatal("worker container was never created")
	}
	const prefix = "/usr/local/lib/artex-pycache"
	for _, want := range []string{
		"PYTHONPYCACHEPREFIX=" + prefix,
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONNOUSERSITE=1",
	} {
		found := false
		for _, kv := range worker.Env {
			if kv == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("worker env missing %q: %v", want, worker.Env)
		}
	}
	for _, kv := range worker.Env {
		if strings.HasPrefix(kv, "PYTHONSAFEPATH=") {
			t.Fatalf("worker env sets %q; sibling imports from /workspace would break", kv)
		}
	}
	for _, dir := range []string{"/workspace", "/tmp", "/home/exec"} {
		spec, ok := worker.HostConfig.Tmpfs[prefix+dir]
		if !ok {
			t.Fatalf("worker tmpfs missing %q: %v", prefix+dir, worker.HostConfig.Tmpfs)
		}
		if !strings.Contains(spec, "noexec") || !strings.Contains(spec, "size=64m") {
			t.Fatalf("pycache tmpfs %q = %q, want noexec and 64m", prefix+dir, spec)
		}
	}
}

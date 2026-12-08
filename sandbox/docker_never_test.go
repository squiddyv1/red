package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

// dockerNets answers GET /networks: egress-net (IPv4 and ULA), the task network,
// the default bridge, and a macvlan LAN whose gateway is a router, not the host.
const dockerNets = `[
 {"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"},{"Subnet":"fd5e:1c2a:9b40::/64"}]}},
 {"Name":"artex-task-n1","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.25.0.0/16","Gateway":"172.25.0.1"}]}},
 {"Name":"bridge","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]}},
 {"Name":"lan","Driver":"macvlan","IPAM":{"Config":[{"Subnet":"192.168.1.0/24","Gateway":"192.168.1.1"}]}}]`

// fakeNeverDocker is a Docker API for Exec on task "n1". It records the Env of
// the last proxy created, the proxies created, and the removals by name.
type fakeNeverDocker struct {
	mu               sync.Mutex
	nets             string // GET /networks body; "" answers 500
	env              []string
	creates, removes int
}

func newFakeNeverDocker(t *testing.T) (*DockerBackend, *fakeNeverDocker) {
	t.Helper()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	f := &fakeNeverDocker{nets: dockerNets}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /networks":
			if f.nets == "" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(f.nets))
		case "GET /networks/artex-task-n1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true,
				"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "n1"}})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte(`{}`))
		case "DELETE /containers/artex-egress-n1":
			f.removes++
		case "POST /containers/create":
			if r.URL.Query().Get("name") == "artex-egress-n1" {
				var spec struct{ Env []string }
				_ = json.NewDecoder(r.Body).Decode(&spec)
				f.env, f.creates = spec.Env, f.creates+1
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": strings.TrimPrefix(r.URL.Query().Get("name"), "artex-")})
		case "POST /containers/worker-n1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/logs") {
				_, _ = w.Write(dockerLogFrame(2, EgressProxyReadyMark+"\n"))
				return
			}
			// starts, network connects, other removals
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)
	return b, f
}

func (f *fakeNeverDocker) envValue(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, kv := range f.env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}

func (f *fakeNeverDocker) counts() (creates, removes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates, f.removes
}

func (f *fakeNeverDocker) setNets(nets string) {
	f.mu.Lock()
	f.nets = nets
	f.mu.Unlock()
}

// A Docker task's proxy never-list covers the fixed denied ranges, the egress
// and task network subnets, every bridge gateway (an address of the Docker
// host), and the NAT64 forms of the denied IPv4 ranges; the rest of a wide
// scope stays open.
func TestDockerNeverListIncludesEgressNetAndGateways(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		scope        []string
		open, closed []string
	}{
		{[]string{"0.0.0.0/0", "::/0"},
			[]string{"203.0.113.10", "10.1.2.3", "172.20.0.5", "172.17.0.5", "2001:db8::10", "fd00:1::5", "64:ff9b::cb00:710a"},
			[]string{"169.254.169.254", "168.63.129.16", "100.100.100.200", "127.0.0.1", "0.0.0.0", "172.18.0.3", "172.18.0.1",
				"172.25.0.1", "172.25.0.2", "172.17.0.1", "::1", "::", "fd00:ec2::254", "fd20:ce::254", "fe80::1",
				"fd5e:1c2a:9b40::3", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b::a00:1"}},
		// A private range that holds the egress network.
		{[]string{"172.16.0.0/12"}, []string{"172.20.0.5"}, []string{"172.18.0.3", "172.17.0.1", "169.254.169.254"}},
		// Scopes naming never-reachable addresses do not open them.
		{[]string{"169.254.169.254", "172.18.0.3/32", "fd00:ec2::254/128", "127.0.0.0/8"}, nil,
			[]string{"169.254.169.254", "172.18.0.3", "fd00:ec2::254", "127.0.0.1"}},
	} {
		b, f := newFakeNeverDocker(t)
		if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: c.scope}); err != nil {
			t.Fatalf("scope %v: Exec: %v", c.scope, err)
		}
		never := f.envValue("ARTEX_NEVER_CIDRS")
		if never == "" {
			t.Fatalf("scope %v: proxy got no ARTEX_NEVER_CIDRS", c.scope)
		}
		for _, p := range []string{"172.18.0.0/16", "172.25.0.0/16", "172.17.0.1/32", "169.254.0.0/16"} {
			if !slices.Contains(ParseCSV(never), p) {
				t.Errorf("scope %v: ARTEX_NEVER_CIDRS %q lacks %s", c.scope, never, p)
			}
		}
		var neverPrefixes []netip.Prefix
		for _, n := range ParseCSV(never) {
			neverPrefixes = append(neverPrefixes, netip.MustParsePrefix(n).Masked())
		}
		covers := func(h string) bool {
			a := netip.MustParseAddr(h).Unmap()
			for _, p := range neverPrefixes {
				if p.Contains(a) {
					return true
				}
			}
			return false
		}
		for _, a := range c.closed {
			if !covers(a) {
				t.Errorf("scope %v: %s is not in ARTEX_NEVER_CIDRS %q", c.scope, a, never)
			}
		}
		for _, a := range c.open {
			if covers(a) {
				t.Errorf("scope %v: %s must stay outside ARTEX_NEVER_CIDRS %q", c.scope, a, never)
			}
		}
	}
}

func TestEgressPolicyNeverListRefusesScopes(t *testing.T) {
	p, err := NewEgressPolicy("never", nil, []string{"0.0.0.0/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Never = mustParsePrefixes(neverCIDRs)
	ctx := context.Background()
	for _, h := range []string{"169.254.169.254", "127.0.0.1", "0.0.0.0", "::1"} {
		if _, err := p.ResolveAndCheck(ctx, h); err == nil {
			t.Errorf("ResolveAndCheck(%s) allowed by 0.0.0.0/0 despite the never-list", h)
		}
	}
	if _, err := p.ResolveAndCheck(ctx, "203.0.113.10"); err != nil {
		t.Fatalf("ResolveAndCheck(public) = %v, want allowed", err)
	}
}

// No proxy runs when the networks cannot be read: none is created, and the
// running one is removed rather than kept with its old scope.
func TestDockerNeverListFailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, nets := range []string{"", `[{"Name":"egress-net","IPAM":{"Config":"x"}}]`, `[]`,
		`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Gateway":"172.18.0.1"}]}}]`,
		`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/33"}]}}]`,
		`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"x"}]}}]`,
	} {
		b, f := newFakeNeverDocker(t)
		if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
			t.Fatalf("first Exec: %v", err)
		}
		f.setNets(nets)
		if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: []string{"0.0.0.0/0"}}); err == nil {
			t.Errorf("networks %q: Exec with a new scope succeeded", nets)
		}
		if creates, removes := f.counts(); creates != 1 || removes != 2 {
			t.Errorf("networks %q: %d proxies created, %d removed; want the first removed and no second", nets, creates, removes)
		}
	}
}

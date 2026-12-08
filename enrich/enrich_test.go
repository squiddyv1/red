package enrich

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

// TestCloseWaitsForInFlightJob is the regression test for ticket 36: Close must
// drain the worker pool, so an UpsertIP/UpsertHTTPService already running cannot
// outlive Close and race a closing PG pool.
func TestCloseWaitsForInFlightJob(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var runs atomic.Int32

	e := &Engine{
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
		exec: func(job) {
			if runs.Add(1) == 1 {
				close(started)
			}
			<-release
		},
	}
	e.start(1)
	e.ProbeSite(context.Background(), 1, "http://example.invalid/")

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("job never started")
	}

	closed := make(chan struct{})
	go func() {
		e.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a job was still in flight")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the in-flight job finished")
	}

	// Close is idempotent.
	e.Close()
	e.Close()

	// No worker may still be running after Close: a job enqueued now is never run.
	// Enqueue after Close must also neither panic nor block.
	before := runs.Load()
	e.ProbeSite(context.Background(), 2, "http://example.invalid/2")
	time.Sleep(100 * time.Millisecond)
	if got := runs.Load(); got != before {
		t.Fatalf("worker still running after Close: %d extra job(s) ran", got-before)
	}
}

// countingDNS is the resolver of the enrichment engine in these tests: a local
// DNS server that counts the queries per name and answers none, so a lookup
// writes nothing (there is no asset store here).
type countingDNS struct {
	mu   sync.Mutex
	seen map[string]int
}

func startCountingDNS(t *testing.T) (*countingDNS, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &countingDNS{seen: map[string]int{}}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 {
			name := strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
			s.mu.Lock()
			s.seen[name]++
			s.mu.Unlock()
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return s, pc.LocalAddr().String()
}

func (s *countingDNS) queries(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[name]
}

func (s *countingDNS) waitFor(t *testing.T, name string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for s.queries(name) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the resolver never received a query for %s", name)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func engineAt(t *testing.T, addr string) *Engine {
	t.Helper()
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: []string{addr},
		MaxRetries:    1,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	e := New(nil, nil, 1)
	e.resolv = resolv
	t.Cleanup(e.Close)
	return e
}

// gateOff is the context of a call whose target gate is off: the gate does not
// decide and the lookup runs as before.
func gateOff() context.Context {
	return intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return false }})
}

// testInterceptor is a gate that reads its pins, exemptions and grants from the
// test database. It skips the test when no database is configured.
func testInterceptor(t *testing.T) *intercept.Interceptor {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) - skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return intercept.New(d)
}

// insert_assets queues a DNS lookup for every domain asset it writes. The lookup
// leaves through the panel resolver, past the sandbox egress boundary, so under a
// gated scope a name nothing approved for the task (no pin, stored exemption or
// egress grant) must not be looked up: its labels are a channel to its name
// server. A name a stored exemption approves is still resolved, on any port.
func TestEnrichDNSRequiresApprovedName(t *testing.T) {
	ic := testInterceptor(t)
	prior, _, err := ic.Exemptions()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ic.SetExemptions(nil, "test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _, _ = ic.SetExemptions(prior, "test") })
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID: "1", Enabled: func() bool { return true }, Interceptor: ic,
	})

	s, addr := startCountingDNS(t)
	e := engineAt(t, addr)

	const unapproved = "exfil.never-approved.example"
	e.ResolveDomain(ctx, 1, unapproved)
	// The single worker is ordered: once the drain lookup reached the resolver,
	// the unapproved job ahead of it was decided.
	e.ResolveDomain(gateOff(), 2, "drain.example")
	s.waitFor(t, "drain.example")
	if n := s.queries(unapproved); n != 0 {
		t.Fatalf("%d resolver queries for %s, which nothing approved for the task; want none", n, unapproved)
	}

	// Control: an operator exemption on the name on one port approves the lookup.
	if _, _, err := ic.SetExemptions([]db.TargetExemption{{Host: "pkg.example.com", Port: 443}}, "test"); err != nil {
		t.Fatal(err)
	}
	e.ResolveDomain(ctx, 3, "pkg.example.com")
	s.waitFor(t, "pkg.example.com")
}

// A title inside the first 128 KiB is still found, however deep in a long head
// it sits; the scan stops at the cap, so a title beyond it is not.
func TestExtractTitleScanCap(t *testing.T) {
	pad := strings.Repeat("a", titleScanBytes-4096)
	inCap := []byte("<html><head>" + pad + "<title>Login &amp; Acme</title></head></html>")
	if got := extractTitle(inCap); got != "Login & Acme" {
		t.Fatalf("title inside the scan cap = %q, want %q", got, "Login & Acme")
	}
	beyond := []byte("<html><head>" + strings.Repeat("a", titleScanBytes) + "<title>late</title></head></html>")
	if got := extractTitle(beyond); got != "" {
		t.Fatalf("title beyond the scan cap = %q, want none", got)
	}
}

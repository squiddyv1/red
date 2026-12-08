// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in the asset model and auto-association design doc §5: an async worker pool that
// resolves domains (dnsx) and probes web assets (HTTP, through the recording proxy)
// and writes the results back into the asset graph — creating IP/port nodes,
// resolves/exposes edges, and filling attrs.dns / attrs.http. A domain is resolved
// only for a name the target scope of the asking call approves (lookupAllowed); HTTP
// probing is gated by RoE (§5.2).
package enrich

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

type jobKind int

const (
	jobDNS  jobKind = iota // resolve a domain
	jobHTTP                // probe a web asset (site)
)

type job struct {
	kind jobKind
	id   int64           // asset id (domain for DNS, site for HTTP)
	arg  string          // host (DNS) or url (HTTP)
	ctx  context.Context // carries the target scope the lookup or the probe runs under
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as     *db.AssetStore
	resolv *dnsx.DNSX
	client *http.Client

	// sandboxPolicy returns the task's egress policy while the panel runs in
	// ARTEX_SANDBOX=required mode, nil otherwise. It is set once, before jobs.
	sandboxPolicy func(context.Context) *sandbox.EgressPolicy

	jobs   chan job
	cool   sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	once   sync.Once
	wg     sync.WaitGroup // one per worker; Close waits on it
	closed chan struct{}
	exec   func(job) // runs one job; nil = the real DNS/HTTP work (test seam)
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		log.Printf("[enrich] dnsx init failed, DNS resolution disabled: %v", err)
		resolv = nil
	}
	e := &Engine{
		as:     as,
		resolv: resolv,
		client: buildClient(proxy),
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
	}
	e.start(workers)
	return e
}

// start launches the worker pool.
func (e *Engine) start(workers int) {
	e.wg.Add(workers)
	for i := 0; i < workers; i++ {
		go e.worker()
	}
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live) and skips
// TLS verification (the proxy re-signs with its MITM CA; targets are often
// self-signed — this is a pentest probe). Every connection goes through
// intercept.PinnedDialer, under the target scope of the request's context: a
// probe without a scope is refused. When the scope's gate is on, the probe
// connects to the target itself, without the proxy, so that the dialer decides
// on the target and connects only to the addresses a pin covers.
func buildClient(proxy func() string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
		DialContext:         intercept.PinnedDialer("enrich", true),
	}
	if proxy != nil {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if intercept.GateOn(req.Context()) {
				return nil, nil // direct: the dialer decides on the target
			}
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// SetSandboxPolicy installs the source of the task egress policy applied to
// panel-side HTTP probes while ARTEX_SANDBOX=required. It must return nil when
// the sandbox is off; the probe then keeps the recording-proxy path. Set it once
// at construction, before any job is enqueued.
func (e *Engine) SetSandboxPolicy(policy func(context.Context) *sandbox.EgressPolicy) {
	e.sandboxPolicy = policy
}

// sandboxClient probes through the task's sandbox egress policy: every connection
// is resolved, checked and pinned by the policy, with no proxy and no environment
// proxy, so a proxy cannot route around it. The pinned address then goes through
// the target gate's pinned dialer, as on the recording-proxy client: a probe
// without a target scope is refused, and a gated scope still needs a pin. This
// is the order the WebFetch and http tool sandbox dialers use. Redirects stay
// off, as on the recording-proxy client.
func sandboxClient(policy *sandbox.EgressPolicy) *http.Client {
	gate := intercept.PinnedDialer("enrich", true)
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("sandbox enrich blocked invalid target %q: %w", addr, err)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port <= 0 || port > 65535 {
				return nil, fmt.Errorf("sandbox enrich blocked invalid port %q", portStr)
			}
			ip, err := policy.ResolveAndCheck(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("sandbox enrich blocked: %w", err)
			}
			return gate(ctx, network, net.JoinHostPort(ip.String(), portStr))
		},
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset. host is the FQDN.
// ctx carries the target scope of the call that asks for the lookup: the lookup
// runs only if that scope approves host when the job runs (see lookupAllowed).
// No-op for an empty engine.
func (e *Engine) ResolveDomain(ctx context.Context, id int64, host string) {
	e.enqueue(job{kind: jobDNS, id: id, arg: host, ctx: ctx})
}

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
// ctx carries the target scope of the call that asks for the probe: the probe
// connects under that scope, under the task's sandbox egress policy while
// ARTEX_SANDBOX is required (see buildClient and sandboxClient).
func (e *Engine) ProbeSite(ctx context.Context, id int64, rawURL string) {
	e.enqueue(job{kind: jobHTTP, id: id, arg: rawURL, ctx: ctx})
}

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		log.Printf("[enrich] queue full, dropping job kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers and waits for them to finish, so an in-flight
// UpsertIP/UpsertHTTPService has completed before Close returns (idempotent).
// Jobs still queued but not started are dropped; enqueueing after Close is a
// no-op (the non-blocking send just fills the buffer).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
	e.wg.Wait()
}

func (e *Engine) worker() {
	defer e.wg.Done()
	for {
		select {
		case <-e.closed:
			return
		default:
		}
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			e.run(j)
		}
	}
}

// run executes one job (or the test hook, when set).
func (e *Engine) run(j job) {
	if e.exec != nil {
		e.exec(j)
		return
	}
	switch j.kind {
	case jobDNS:
		if err := e.lookupAllowed(j.ctx, j.arg); err != nil {
			log.Printf("[enrich] DNS lookup refused: host=%s err=%v", j.arg, err)
		} else {
			e.doDNS(j.id, j.arg)
		}
	case jobHTTP:
		e.doHTTP(j.ctx, j.id, j.arg)
	}
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

// gateAllowsName is the target gate's decision on a name the panel is about to
// resolve on its own. A lookup leaves the panel through its resolver, so it
// takes the decision an HTTP probe of the name takes: the gate on the scope ctx
// carries (intercept.LookupAllowed: no scope refuses, a gated scope needs the
// name approved). An address is not resolved by the gate, so it passes here;
// the sandbox policy checks it without a lookup.
func (e *Engine) gateAllowsName(ctx context.Context, host string) error {
	if isIPLiteral(host) {
		return nil
	}
	return intercept.LookupAllowed(ctx, host)
}

// lookupAllowed decides, when a DNS job is about to run, whether the panel may
// resolve host for the call that queued it: the target gate on the scope ctx
// carries (gateAllowsName) and, while ARTEX_SANDBOX is required, the task's
// sandbox egress scope, checked on the name before anything is resolved.
func (e *Engine) lookupAllowed(ctx context.Context, host string) error {
	if err := e.gateAllowsName(ctx, host); err != nil {
		return err
	}
	if e.sandboxPolicy != nil {
		if policy := e.sandboxPolicy(ctx); policy != nil && !policy.AllowsDomain(host) {
			return fmt.Errorf("sandbox egress denied: domain %q is not in the task scope", host)
		}
	}
	return nil
}

// isIPLiteral reports whether host is an address, which has nothing to resolve.
func isIPLiteral(host string) bool {
	h := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	_, err := netip.ParseAddr(h)
	return err == nil
}

func (e *Engine) doDNS(id int64, host string) {
	if e.resolv == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "A",
			RecordValue: []string{a},
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
	}
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(ctx context.Context, id int64, rawURL string) {
	host := hostOf(rawURL)
	if host == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "artex-enrich/1.0")
	client := e.client
	if e.sandboxPolicy != nil {
		if policy := e.sandboxPolicy(ctx); policy != nil {
			// The target gate decides first: CheckURL resolves names in the
			// sandbox scope, and an agent-chosen name the gate has not approved
			// must not reach DNS. The probe connects under the policy, without
			// the recording or environment proxy.
			if err := e.gateAllowsName(ctx, host); err != nil {
				log.Printf("[enrich] HTTP probe refused: url=%s err=%v", rawURL, err)
				return
			}
			if err := policy.CheckURL(ctx, rawURL); err != nil {
				log.Printf("[enrich] HTTP probe blocked by sandbox egress policy: url=%s err=%v", rawURL, err)
				return
			}
			client = sandboxClient(policy)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	title := extractTitle(body)
	_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:           rawURL,
		StatusCode:    &statusCode,
		ContentLength: &bodyLen,
		PageTitle:     title,
	})
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

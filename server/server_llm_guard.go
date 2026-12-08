package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/internal/netguard"
)

// This file guards the URLs an operator can type into the LLM settings: POST
// /api/llm/models and POST /api/llm/test. Both make the server send a real
// request to a caller-supplied base URL (and proxy), so without a guard the pair
// is a general-purpose SSRF primitive: a caller can read loopback admin ports,
// cloud metadata, or anything an intranet exposes. The guard validates the URL
// before any request, dials through a Control hook that re-checks the address
// actually connected to (DNS rebinding), and re-validates every redirect.
//
// A local or LAN model server (Ollama, host.docker.internal) is a normal setup:
// list its exact host:port in ARTEX_LLM_PRIVATE_ENDPOINTS. The code-owned
// default Ollama endpoint needs no listing.

const maxModelRedirects = 5

// LLMPrivateEndpointsEnv is an opt-in comma-separated allow-list of exact
// host:port entries (for example "127.0.0.1:11434,host.docker.internal:11434")
// that the model guard may contact on loopback or private addresses. Unset or
// empty enforces the strict public-only policy.
const LLMPrivateEndpointsEnv = netguard.LLMPrivateEndpointsEnv

type modelURLRefusalError struct {
	msg string
}

func (e *modelURLRefusalError) Error() string { return e.msg }

func modelRefusal(format string, args ...any) error {
	return &modelURLRefusalError{msg: fmt.Sprintf(format, args...)}
}

func urlEffectivePort(u *url.URL) (int, bool) {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return 0, false
		}
		return n, true
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80, true
	case "https":
		return 443, true
	default:
		return 0, false
	}
}

func parsePrivateModelEndpoints(raw string) map[string]bool {
	out := map[string]bool{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(entry)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		normHost, ok := netguard.NormalizeHost(host)
		if !ok {
			continue
		}
		out[net.JoinHostPort(normHost, strconv.Itoa(port))] = true
	}
	return out
}

func sameRedirectHost(a, b *url.URL) bool {
	ha := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Hostname())), ".")
	hb := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(b.Hostname())), ".")
	return ha != "" && ha == hb
}

func isLocalhostName(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// isBlockedModelAddr decides one address under the model policy. allowPrivate is
// true only for a host:port listed in ARTEX_LLM_PRIVATE_ENDPOINTS: such a target
// may be loopback, RFC1918/ULA, CGNAT or benchmarking, but never link-local,
// metadata, unspecified, multicast or reserved.
func (s *Server) isBlockedModelAddr(addr netip.Addr, allowPrivate bool) bool {
	if !addr.IsValid() {
		return true
	}
	addr = netguard.Normalize(addr)
	if s != nil && s.allowLoopbackModels && addr.IsLoopback() {
		return false
	}
	if !netguard.IsNonPublic(addr) {
		return false
	}
	return !(allowPrivate && netguard.AllowlistedPrivate(addr))
}

func (s *Server) lookupModelIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if s != nil && s.modelLookupIP != nil {
		return s.modelLookupIP(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

type modelURLGuard struct {
	s                *Server
	privateEndpoints map[string]bool
	defaultOllama    atomic.Bool
	mu               sync.Mutex
	allowedDialAddrs map[string]bool
}

func newModelURLGuard(s *Server) *modelURLGuard {
	return &modelURLGuard{
		s:                s,
		privateEndpoints: parsePrivateModelEndpoints(os.Getenv(LLMPrivateEndpointsEnv)),
	}
}

func (g *modelURLGuard) allowDialAddr(addr netip.Addr, port int) {
	if !addr.IsValid() || port < 1 || port > 65535 {
		return
	}
	key := net.JoinHostPort(netguard.Normalize(addr).String(), strconv.Itoa(port))
	g.mu.Lock()
	if g.allowedDialAddrs == nil {
		g.allowedDialAddrs = map[string]bool{}
	}
	g.allowedDialAddrs[key] = true
	g.mu.Unlock()
}

func (g *modelURLGuard) isAllowedDialAddr(addr netip.Addr, port string) bool {
	key := net.JoinHostPort(netguard.Normalize(addr).String(), port)
	g.mu.Lock()
	ok := g.allowedDialAddrs[key]
	g.mu.Unlock()
	return ok
}

// blockDial is the Dialer.Control hook: it sees the address actually connected
// to, so it also covers DNS rebinding.
func (g *modelURLGuard) blockDial(_, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return modelRefusal("target address is not allowed")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return modelRefusal("target address is not allowed")
	}
	if g.s.isBlockedModelAddr(addr, g.isAllowedDialAddr(addr, port)) {
		return modelRefusal("target address is not allowed")
	}
	return nil
}

// allowDefaultOllama lets the guard dial the built-in Ollama endpoint under its
// usual addresses. That URL is code-owned, not caller input: caller-supplied
// URLs are not relaxed.
func (g *modelURLGuard) allowDefaultOllama() {
	du, err := url.Parse(agent.DefaultOllamaBaseURL)
	if err != nil {
		return
	}
	port, ok := urlEffectivePort(du)
	if !ok {
		return
	}
	g.defaultOllama.Store(true)
	for _, raw := range []string{"127.0.0.1", "::1"} {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		g.allowDialAddr(addr, port)
	}
}

// CheckRedirect validates each redirect target like the original URL. With an
// HTTP proxy the proxy fetches the target itself, so the dial guard alone would
// not see it. Cross-host redirects are allowed only on address validation, not
// for credential replay: the model clients themselves refuse a cross-origin hop
// (agent.sameOriginRedirect), and this policy is used by the connection test,
// whose credentials are the ones just validated for the original endpoint.
func (g *modelURLGuard) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxModelRedirects {
		return modelRefusal("too many redirects")
	}
	if len(via) > 0 {
		prev := via[len(via)-1].URL
		prevScheme := strings.ToLower(prev.Scheme)
		nextScheme := strings.ToLower(req.URL.Scheme)
		if nextScheme != prevScheme {
			if !(prevScheme == "http" && nextScheme == "https" && sameRedirectHost(prev, req.URL)) {
				return modelRefusal("redirect scheme change is not allowed")
			}
		}
	}
	if g.defaultOllama.Load() && len(via) > 0 && via[0].URL != nil {
		origin := via[0].URL
		if strings.EqualFold(req.URL.Scheme, origin.Scheme) && strings.EqualFold(req.URL.Host, origin.Host) {
			return nil
		}
	}
	if _, err := g.validateURL(req.Context(), req.URL.String(), "redirect"); err != nil {
		return err
	}
	return nil
}

// validateURL validates a base_url candidate, proxy URL, or redirect target.
// Only http and https URLs are permitted (a SOCKS5 proxy would hide the real
// destination from the dial guard); hosts must resolve strictly to public
// addresses unless their exact host:port is listed in
// ARTEX_LLM_PRIVATE_ENDPOINTS. Errors never include resolved IP addresses.
func (g *modelURLGuard) validateURL(ctx context.Context, rawURL, role string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, modelRefusal("invalid %s URL", role)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, modelRefusal("%s URL must use http or https", role)
	}
	if u.Opaque != "" || u.Host == "" {
		return nil, modelRefusal("invalid %s URL", role)
	}
	port, ok := urlEffectivePort(u)
	if !ok {
		return nil, modelRefusal("invalid %s URL", role)
	}
	normHost, ok := netguard.NormalizeHost(u.Hostname())
	if !ok {
		return nil, modelRefusal("invalid %s URL host", role)
	}
	allowPrivate := g.privateEndpoints[net.JoinHostPort(normHost, strconv.Itoa(port))]

	if addr, err := netip.ParseAddr(normHost); err == nil {
		if g.s.isBlockedModelAddr(addr, allowPrivate) {
			return nil, modelRefusal("%s URL host is not allowed", role)
		}
		if allowPrivate {
			g.allowDialAddr(addr, port)
		}
		return u, nil
	}
	allowLoopback := g.s != nil && g.s.allowLoopbackModels
	if !allowPrivate && !allowLoopback && isLocalhostName(normHost) {
		return nil, modelRefusal("%s URL host is not allowed", role)
	}
	addrs, err := g.s.lookupModelIPs(ctx, normHost)
	if err != nil || len(addrs) == 0 {
		return nil, modelRefusal("failed to resolve %s host", role)
	}
	for _, addr := range addrs {
		if g.s.isBlockedModelAddr(addr, allowPrivate) {
			return nil, modelRefusal("%s URL host is not allowed", role)
		}
	}
	if allowPrivate {
		for _, addr := range addrs {
			g.allowDialAddr(addr, port)
		}
	}
	return u, nil
}

// proxyAddrBlocked decides one address for the operator-supplied transport
// proxy. A proxy may sit on loopback or a private LAN, but never on link-local,
// metadata, unspecified, multicast or reserved addresses.
func proxyAddrBlocked(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = netguard.Normalize(addr)
	return netguard.IsNonPublic(addr) && !netguard.AllowlistedPrivate(addr)
}

// validateProxyURL validates the transport proxy. A proxy is operator input,
// not a model endpoint: loopback and private proxies are allowed so a local or
// corporate proxy keeps working, while metadata/link-local targets and SOCKS5
// are still refused. The proxy's dial addresses are allow-listed for blockDial;
// the model endpoint is validated separately.
func (g *modelURLGuard) validateProxyURL(ctx context.Context, raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, modelRefusal("invalid proxy URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, modelRefusal("proxy URL must use http or https")
	}
	if u.Opaque != "" || u.Host == "" {
		return nil, modelRefusal("invalid proxy URL")
	}
	port, ok := urlEffectivePort(u)
	if !ok {
		return nil, modelRefusal("invalid proxy URL")
	}
	normHost, ok := netguard.NormalizeHost(u.Hostname())
	if !ok {
		return nil, modelRefusal("invalid proxy URL host")
	}
	if addr, err := netip.ParseAddr(normHost); err == nil {
		if proxyAddrBlocked(addr) {
			return nil, modelRefusal("proxy URL host is not allowed")
		}
		g.allowDialAddr(addr, port)
		return u, nil
	}
	addrs, err := g.s.lookupModelIPs(ctx, normHost)
	if err != nil || len(addrs) == 0 {
		return nil, modelRefusal("failed to resolve proxy host")
	}
	for _, addr := range addrs {
		if proxyAddrBlocked(addr) {
			return nil, modelRefusal("proxy URL host is not allowed")
		}
	}
	for _, addr := range addrs {
		g.allowDialAddr(addr, port)
	}
	return u, nil
}

// modelTransport returns a transport that dials through the guard (every
// connection, to the target or to the proxy, is checked on the address it
// connects to), never reads the *_PROXY environment, and uses proxyURL when
// non-nil. Shared by POST /api/llm/models and POST /api/llm/test.
func (s *Server) modelTransport(guard *modelURLGuard, proxyURL *url.URL) *http.Transport {
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.Proxy = nil
	if proxyURL != nil {
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: guard.blockDial}).DialContext
	return transport
}

// isDefaultOllama reports whether cfg targets the built-in local Ollama
// endpoint. An empty base URL becomes it, and its usual names on port 11434
// (127.0.0.1, localhost, ::1) are the same code-owned service.
func isDefaultOllama(cfg agent.Config) bool {
	if cfg.Format != agent.FormatOllama {
		return false
	}
	base := strings.TrimSpace(cfg.BaseURL)
	if base == "" {
		return true
	}
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if u.Opaque != "" || u.Host == "" {
		return false
	}
	host, ok := netguard.NormalizeHost(u.Hostname())
	if !ok || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
		return false
	}
	port, ok := urlEffectivePort(u)
	if !ok || port != 11434 {
		return false
	}
	path := strings.TrimRight(u.Path, "/")
	return path == "" || path == "/v1"
}

// checkModelRoute runs the connection test's guard over a config about to be
// saved: its proxy and endpoint, except the built-in Ollama default.
func (s *Server) checkModelRoute(ctx context.Context, cfg agent.Config) error {
	guard := newModelURLGuard(s)
	if p := strings.TrimSpace(cfg.Proxy); p != "" {
		if _, err := guard.validateProxyURL(ctx, p); err != nil {
			return err
		}
	}
	if isDefaultOllama(cfg) || strings.TrimSpace(cfg.BaseURL) == "" {
		return nil
	}
	_, err := guard.validateURL(ctx, cfg.BaseURL, "endpoint")
	return err
}

// guardModelConfig gives cfg an HTTP client that validates the proxy and each
// request URL, checks every dialled address, and keeps redirects on the
// configured origin — so a stored profile the guard refuses gets no request and
// no key at run time.
func (s *Server) guardModelConfig(cfg agent.Config) agent.Config {
	guard := newModelURLGuard(s)
	checkURL := true
	if isDefaultOllama(cfg) {
		guard.allowDefaultOllama()
		checkURL = false
	}
	proxy := strings.TrimSpace(cfg.Proxy)
	var proxyURL *url.URL
	if u, err := url.Parse(proxy); proxy != "" && err == nil {
		scheme := strings.ToLower(u.Scheme)
		if scheme == "http" || scheme == "https" {
			u.Scheme = scheme
			proxyURL = u
		}
	}
	cfg.HTTPTransport = &guardedModelTransport{guard: guard, base: s.modelTransport(guard, proxyURL), proxy: proxy, checkURL: checkURL}
	cfg.RedirectPolicy = sameOriginModelRedirects{guard: guard}
	return cfg
}

// guardedModelTransport validates the proxy and request URL before every
// request; a refused proxy, SOCKS5 included, refuses all of them.
type guardedModelTransport struct {
	guard    *modelURLGuard
	base     *http.Transport
	proxy    string
	checkURL bool
}

func (t *guardedModelTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	refuse := func(err error) (*http.Response, error) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if t.proxy != "" {
		if _, err := t.guard.validateProxyURL(req.Context(), t.proxy); err != nil {
			return refuse(err)
		}
	}
	if t.checkURL {
		if _, err := t.guard.validateURL(req.Context(), req.URL.String(), "endpoint"); err != nil {
			return refuse(err)
		}
	}
	return t.base.RoundTrip(req)
}

// sameOriginModelRedirects keeps the model client's own rule, a hop that
// leaves the configured origin is returned as the final response so the
// credentials are not replayed there, and validates the others with the guard.
type sameOriginModelRedirects struct{ guard *modelURLGuard }

func (p sameOriginModelRedirects) CheckRedirect(req *http.Request, via []*http.Request) error {
	if origin := via[0].URL; !strings.EqualFold(req.URL.Scheme, origin.Scheme) || !strings.EqualFold(req.URL.Host, origin.Host) {
		return http.ErrUseLastResponse
	}
	return p.guard.CheckRedirect(req, via)
}

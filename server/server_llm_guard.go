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

// allowDefaultOllama lets the guard dial the exact host:port of the built-in
// Ollama default. That URL is code-owned, not caller input: caller-supplied URLs
// are not relaxed.
func (g *modelURLGuard) allowDefaultOllama() {
	du, err := url.Parse(agent.DefaultOllamaBaseURL)
	if err != nil {
		return
	}
	addr, err := netip.ParseAddr(du.Hostname())
	if err != nil {
		return
	}
	if port, ok := urlEffectivePort(du); ok {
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

// isDefaultOllama reports whether cfg is an Ollama config on the built-in
// default URL, which an empty base URL becomes. That URL is code-owned.
func isDefaultOllama(cfg agent.Config) bool {
	base := strings.TrimSpace(cfg.BaseURL)
	return cfg.Format == agent.FormatOllama && (base == "" || base == agent.DefaultOllamaBaseURL)
}

// checkModelRoute applies the connection test's checks to the endpoint and
// proxy of a model config that is about to be saved: both must pass the model
// URL guard, except the built-in Ollama default.
func (s *Server) checkModelRoute(ctx context.Context, cfg agent.Config) error {
	guard := newModelURLGuard(s)
	if p := strings.TrimSpace(cfg.Proxy); p != "" {
		if _, err := guard.validateURL(ctx, p, "proxy"); err != nil {
			return err
		}
	}
	if isDefaultOllama(cfg) || strings.TrimSpace(cfg.BaseURL) == "" {
		return nil
	}
	_, err := guard.validateURL(ctx, cfg.BaseURL, "endpoint")
	return err
}

// guardModelConfig returns cfg with an HTTP client that goes through the model
// URL guard like the connection test's: the proxy and each request URL are
// validated before the request is sent, every connection is checked on the
// address it dials (a name that later resolves to a refused address is still
// refused), and a redirect is validated and must stay on the configured origin.
// Every completion provider the server builds uses it, so a stored profile the
// guard refuses gets no request, and no key, at run time.
func (s *Server) guardModelConfig(cfg agent.Config) agent.Config {
	guard := newModelURLGuard(s)
	checkURL := true
	if isDefaultOllama(cfg) {
		guard.allowDefaultOllama()
		checkURL = false
	}
	proxy := strings.TrimSpace(cfg.Proxy)
	var proxyURL *url.URL
	if u, err := url.Parse(proxy); proxy != "" && err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		proxyURL = u
	}
	cfg.HTTPTransport = &guardedModelTransport{guard: guard, base: s.modelTransport(guard, proxyURL), proxy: proxy, checkURL: checkURL}
	cfg.RedirectPolicy = sameOriginModelRedirects{guard: guard}
	return cfg
}

// guardedModelTransport validates the proxy and the request URL with the guard
// before each request (a refused proxy, SOCKS5 included, refuses every request).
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
		if _, err := t.guard.validateURL(req.Context(), t.proxy, "proxy"); err != nil {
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

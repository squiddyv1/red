package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// TestModelGuardRefusesPrivateTargetsByDefault is the GHSA-7w8h assertion: the
// model-list handler may not be used to reach loopback, private or metadata
// addresses unless the exact host:port is allow-listed.
func TestModelGuardRefusesPrivateTargetsByDefault(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{})
	for _, raw := range []string{
		"http://127.0.0.1:11434/v1",
		"http://[::1]:8080/v1",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/",
		"http://10.0.0.5:8000/v1",
		"http://192.168.1.2/v1",
		"http://100.64.0.1/v1",
		"http://198.18.0.1/v1",
		"http://192.0.0.5/v1",
		"http://0.0.0.1/v1",
		"http://localhost:11434/v1",
		"http://models.localhost/v1",
		"socks5://127.0.0.1:9050",
		"file:///etc/passwd",
	} {
		if _, err := g.validateURL(context.Background(), raw, "endpoint"); err == nil {
			t.Errorf("%s should be refused", raw)
		}
	}
	for _, raw := range []string{"https://api.openai.com/v1", "https://8.8.8.8/v1"} {
		if _, err := g.validateURL(context.Background(), raw, "endpoint"); err != nil {
			t.Errorf("%s should be allowed: %v", raw, err)
		}
	}
}

func TestModelGuardAllowsListedPrivateEndpoint(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "127.0.0.1:11434, host.docker.internal:11434")
	g := newModelURLGuard(&Server{})
	if _, err := g.validateURL(context.Background(), "http://127.0.0.1:11434/v1", "endpoint"); err != nil {
		t.Fatalf("allow-listed loopback endpoint refused: %v", err)
	}
	if err := g.blockDial("", "127.0.0.1:11434", nil); err != nil {
		t.Fatalf("dial of the allow-listed address refused: %v", err)
	}
	// The same host on another port is not the listed route.
	if err := g.blockDial("", "127.0.0.1:9999", nil); err == nil {
		t.Fatal("a different port on the allow-listed host must be refused")
	}
	if err := g.blockDial("", "169.254.169.254:80", nil); err == nil {
		t.Fatal("metadata must stay refused even with an allow-list")
	}
}

func TestModelGuardDefaultOllama(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{})
	if err := g.blockDial("", "127.0.0.1:11434", nil); err == nil {
		t.Fatal("the code-owned Ollama default must not be dialable until it is allowed")
	}
	g.allowDefaultOllama()
	for _, dial := range []string{"127.0.0.1:11434", "[::1]:11434"} {
		if err := g.blockDial("", dial, nil); err != nil {
			t.Fatalf("the code-owned Ollama default must dial %s: %v", dial, err)
		}
	}
}

// The code-owned default is reached under its usual names too: a profile or
// ARTEX_LLM_BASE_URL that says localhost or ::1 on 11434 is the same local
// Ollama, not a caller-supplied private endpoint.
func TestDefaultOllamaAliases(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{}
	for _, raw := range []string{
		"",
		"http://127.0.0.1:11434/v1",
		"http://localhost:11434",
		"http://localhost:11434/v1",
		"http://[::1]:11434",
		"http://[::1]:11434/v1",
	} {
		cfg := agent.ConfigFrom("ollama", "llama3.2", raw, "", "")
		if !isDefaultOllama(cfg) {
			t.Errorf("isDefaultOllama(%q) = false, want true", raw)
		}
		if err := s.checkModelRoute(context.Background(), cfg); err != nil {
			t.Errorf("checkModelRoute(%q) = %v, want nil", raw, err)
		}
		guarded := s.guardModelConfig(cfg)
		tr, ok := guarded.HTTPTransport.(*guardedModelTransport)
		if !ok {
			t.Fatalf("guardModelConfig(%q) transport = %T, want *guardedModelTransport", raw, guarded.HTTPTransport)
		}
		if tr.checkURL {
			t.Errorf("guardModelConfig(%q) still validates the request URL", raw)
		}
		for _, dial := range []string{"127.0.0.1:11434", "[::1]:11434"} {
			if err := tr.guard.blockDial("", dial, nil); err != nil {
				t.Errorf("%q dial %s: %v", raw, dial, err)
			}
		}
	}
}

func TestModelGuardLoopbackSeam(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{allowLoopbackModels: true})
	if _, err := g.validateURL(context.Background(), "http://127.0.0.1:43210/v1", "endpoint"); err != nil {
		t.Fatalf("loopback seam must allow a local test endpoint: %v", err)
	}
	if _, err := g.validateURL(context.Background(), "http://169.254.169.254/", "endpoint"); err == nil {
		t.Fatal("the loopback seam must not allow metadata")
	}
}

func TestModelGuardResolvesNames(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "internal.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}}
	g := newModelURLGuard(s)
	if _, err := g.validateURL(context.Background(), "https://public.example/v1", "endpoint"); err != nil {
		t.Fatalf("a public name should pass: %v", err)
	}
	if _, err := g.validateURL(context.Background(), "https://internal.example/v1", "endpoint"); err == nil {
		t.Fatal("a name resolving into RFC1918 must be refused")
	}

	// The exact host:port allow-list entry covers the resolved address too.
	g = newModelURLGuard(s)
	g.privateEndpoints["internal.example:443"] = true
	if _, err := g.validateURL(context.Background(), "https://internal.example/v1", "endpoint"); err != nil {
		t.Fatalf("an allow-listed name should pass: %v", err)
	}
	if err := g.blockDial("", "10.0.0.5:443", nil); err != nil {
		t.Fatalf("the allow-listed name's resolved address must dial: %v", err)
	}
	if err := g.blockDial("", "10.0.0.5:8443", nil); err == nil {
		t.Fatal("another port on the resolved address must be refused")
	}
}

func TestModelGuardRedirects(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{})
	via := []*http.Request{httptest.NewRequest(http.MethodGet, "https://8.8.8.8/v1", nil)}

	// Cross-origin redirects are validated as new targets, not followed blindly.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9999/v1", nil)
	if err := g.CheckRedirect(req, via); err == nil {
		t.Fatal("a redirect to loopback must be refused")
	}
	// Same-host scheme downgrades are refused outright.
	req = httptest.NewRequest(http.MethodGet, "http://8.8.8.8/v1", nil)
	err := g.CheckRedirect(req, via)
	if err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("a scheme downgrade must be refused, got %v", err)
	}
	// A public HTTPS target passes.
	req = httptest.NewRequest(http.MethodGet, "https://8.8.8.8/next", nil)
	if err := g.CheckRedirect(req, via); err != nil {
		t.Fatalf("a public same-scheme redirect should pass: %v", err)
	}
}

// The built-in Ollama endpoint is reached by name and port, so a same-origin
// redirect from it must not fall into the private-address URL check.
func TestModelGuardDefaultOllamaRedirect(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{})
	g.allowDefaultOllama()
	from := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:11434/v1/chat/completions", nil)
	to := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:11434/v1/chat/completions?retry=1", nil)
	if err := g.CheckRedirect(to, []*http.Request{from}); err != nil {
		t.Fatalf("same-origin default Ollama redirect refused: %v", err)
	}
	to = httptest.NewRequest(http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	if err := g.CheckRedirect(to, []*http.Request{from}); err == nil {
		t.Fatal("a cross-host redirect to metadata must be refused")
	}
}

func TestIsBlockedModelAddrRanges(t *testing.T) {
	s := &Server{}
	cases := []struct {
		addr         string
		allowPrivate bool
		want         bool
	}{
		{"8.8.8.8", false, false},
		{"2606:4700::1111", false, false},
		{"10.0.0.5", false, true},
		{"10.0.0.5", true, false},
		{"172.16.3.4", true, false},
		{"192.168.1.10", true, false},
		{"fd00::1", true, false},
		{"127.0.0.1", true, false},
		{"100.64.0.1", false, true},
		{"100.64.0.1", true, false},
		{"198.18.0.1", true, false},
		{"169.254.169.254", true, true},
		{"100.100.100.200", true, true},
		{"168.63.129.16", true, true},
		{"fd00:ec2::254", true, true},
		{"fe80::1", true, true},
		{"0.0.0.1", true, true},
		{"192.0.0.5", true, true},
		{"240.0.0.1", true, true},
		{"64:ff9b::8.8.8.8", false, false},
		{"64:ff9b::10.0.0.5", false, true},
		{"64:ff9b::10.0.0.5", true, false},
		{"64:ff9b::169.254.169.254", true, true},
		{"64:ff9b::127.0.0.1", true, false},
		{"2002:808:808::", false, false},
		{"2002:a00:5::", true, false},
		{"2002:a9fe:a9fe::", true, true},
		{"64:ff9b:1::1", true, true},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		if got := s.isBlockedModelAddr(addr, tc.allowPrivate); got != tc.want {
			t.Errorf("isBlockedModelAddr(%s, allowPrivate=%v) = %v, want %v", tc.addr, tc.allowPrivate, got, tc.want)
		}
	}
}

func TestParsePrivateModelEndpoints(t *testing.T) {
	got := parsePrivateModelEndpoints(" 127.0.0.1:11434 , [::1]:8080,host.docker.internal:11434, bad, host:0, a:b:c, 10.0.0.1:70000 ")
	want := map[string]bool{
		"127.0.0.1:11434":            true,
		"[::1]:8080":                 true,
		"host.docker.internal:11434": true,
	}
	if len(got) != len(want) {
		t.Fatalf("parsePrivateModelEndpoints = %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing entry %q in %v", k, got)
		}
	}
}

func fakeModelServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","model":"probe-model","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	t.Cleanup(fake.Close)
	return fake, &hits
}

func lookupPublic(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

func runtimeGuardServer(t *testing.T) (*Manager, *Server) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		t.Skip("postgres unavailable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return m, New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
}

func completeOnce(p llm.Provider) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _, _, err := p.Complete(ctx, llm.CompletionRequest{
		System:   []string{"probe"},
		Messages: []llm.Message{llm.UserText("ping")},
	})
	return err
}

func saveProfileRequest(s *Server, profile map[string]any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(profile)
	rec := httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	return rec
}

func TestLLMRuntimeRefusesGuardedBaseURL(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	m, s := runtimeGuardServer(t)
	fake, hits := fakeModelServer(t)
	base := fake.URL + "/v1"
	name := fmt.Sprintf("t-runtime-guard-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name LIKE $1`, name+"%") })

	if rec := saveProfileRequest(s, map[string]any{"name": name + "-save", "format": "openai", "model": "probe-model", "base_url": base, "api_key": "synthetic-probe-key", "streaming": false}); rec.Code != http.StatusBadRequest {
		t.Errorf("saving a loopback base_url: HTTP %d %s, want 400", rec.Code, rec.Body.String())
	}
	// A proxy is operator input, not a model endpoint: a loopback proxy is
	// allowed to save even though a loopback base URL below is refused.
	if rec := saveProfileRequest(s, map[string]any{"name": name + "-proxy", "format": "openai", "model": "probe-model", "proxy": "http://" + fake.Listener.Addr().String(), "api_key": "synthetic-probe-key", "streaming": false}); rec.Code != http.StatusOK {
		t.Errorf("saving a loopback proxy: HTTP %d %s, want 200 (a proxy is operator input; the base URL guard stays)", rec.Code, rec.Body.String())
	}

	// A profile stored before the save check existed.
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: name + "-stored", Format: "openai", Model: "probe-model", BaseURL: base, APIKey: "synthetic-probe-key"})
	if err != nil {
		t.Fatal(err)
	}
	if prov, _, ok := s.providerForProfile(id); ok {
		if err := completeOnce(prov); err == nil {
			t.Error("a completion through the stored loopback profile succeeded")
		}
	}
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		t.Fatal("stored profile does not load")
	}
	if err := s.applyLLM(cfg); err == nil {
		s.cfgMu.Lock()
		direct := s.llmDirect
		s.cfgMu.Unlock()
		if err := completeOnce(direct); err == nil {
			t.Error("a completion through the global provider succeeded")
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the loopback model server received %d requests carrying the stored key, want 0", n)
	}
}

func TestModelRouteRefusesSOCKSProxy(t *testing.T) {
	m, s := runtimeGuardServer(t)
	name := fmt.Sprintf("t-socks-guard-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name LIKE $1`, name+"%") })
	if rec := saveProfileRequest(s, map[string]any{"name": name, "format": "openai", "model": "probe-model", "proxy": "socks5://proxy.example:1080", "api_key": "synthetic-key", "streaming": false}); rec.Code != http.StatusBadRequest {
		t.Fatalf("saving a SOCKS5 proxy: HTTP %d %s, want 400", rec.Code, rec.Body.String())
	}
}

// A host that passes the URL check but resolves to loopback (DNS rebinding) is
// refused at dial.
func TestGuardModelConfigChecksEveryDial(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{}
	fake, hits := fakeModelServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cfg := s.guardModelConfig(agent.ConfigFrom("openai", "probe-model", "https://model.example/v1", "synthetic-key", ""))
	tr, ok := cfg.HTTPTransport.(*guardedModelTransport)
	if !ok || cfg.RedirectPolicy == nil {
		t.Fatalf("guarded config has transport %T, redirect policy %v", cfg.HTTPTransport, cfg.RedirectPolicy)
	}
	if c, err := tr.base.DialContext(ctx, "tcp", fake.Listener.Addr().String()); err == nil {
		c.Close()
		t.Fatal("a connection to a loopback address was dialled")
	}
	if hits.Load() != 0 {
		t.Fatal("the loopback server was reached")
	}

	t.Setenv(LLMPrivateEndpointsEnv, fake.Listener.Addr().String())
	cfg = s.guardModelConfig(agent.ConfigFrom("openai", "probe-model", fake.URL+"/v1", "synthetic-key", ""))
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fake.URL+"/v1/models", nil)
	resp, err := cfg.HTTPTransport.RoundTrip(req)
	if err != nil {
		t.Fatalf("allow-listed endpoint: %v", err)
	}
	resp.Body.Close()
}

func TestGuardModelConfigRefusesSOCKSProxy(t *testing.T) {
	s := &Server{modelLookupIP: lookupPublic}
	cfg := agent.ConfigFrom("openai", "probe-model", "", "synthetic-key", "socks5://proxy.example:1080")
	req, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/chat/completions", nil)
	if _, err := s.guardModelConfig(cfg).HTTPTransport.RoundTrip(req); err == nil {
		t.Fatal("a request through a SOCKS5 proxy was sent")
	}
}

// A proxy is operator input, not a model endpoint: loopback and LAN proxies
// stay usable, while metadata/link-local and SOCKS5 stay refused.
func TestModelRouteAllowsPrivateProxy(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{modelLookupIP: lookupPublic}
	for _, proxy := range []string{"http://127.0.0.1:8080", "http://10.0.0.5:3128", "http://localhost:8080"} {
		cfg := agent.ConfigFrom("openai", "probe-model", "https://model.example/v1", "synthetic-key", proxy)
		if err := s.checkModelRoute(context.Background(), cfg); err != nil {
			t.Errorf("checkModelRoute(proxy=%q) = %v, want nil", proxy, err)
		}
	}
	for _, proxy := range []string{"http://169.254.169.254:80", "http://[fe80::1]:8080", "socks5://127.0.0.1:1080"} {
		cfg := agent.ConfigFrom("openai", "probe-model", "https://model.example/v1", "synthetic-key", proxy)
		if err := s.checkModelRoute(context.Background(), cfg); err == nil {
			t.Errorf("checkModelRoute(proxy=%q) = nil, want refusal", proxy)
		}
	}
}

func TestGuardModelConfigAllowsPrivateProxy(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var hits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()

	s := &Server{modelLookupIP: lookupPublic}
	cfg := agent.ConfigFrom("openai", "probe-model", "http://model.example/v1", "synthetic-key", strings.Replace(proxy.URL, "http://", "HTTP://", 1))
	req, err := http.NewRequest(http.MethodGet, "http://model.example/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := s.guardModelConfig(cfg).HTTPTransport.RoundTrip(req)
	if err != nil {
		t.Fatalf("request through a loopback proxy: %v", err)
	}
	resp.Body.Close()
	if hits.Load() != 1 {
		t.Fatalf("the loopback proxy saw %d requests, want 1", hits.Load())
	}
}

func TestGuardModelConfigKeepsRedirectsOnOrigin(t *testing.T) {
	s := &Server{modelLookupIP: lookupPublic}
	cfg := s.guardModelConfig(agent.ConfigFrom("openai", "probe-model", "https://model.example/v1", "synthetic-key", ""))
	pol, ok := cfg.RedirectPolicy.(sameOriginModelRedirects)
	if !ok {
		t.Fatalf("redirect policy is %T, want sameOriginModelRedirects", cfg.RedirectPolicy)
	}
	from := (&http.Request{URL: &url.URL{Scheme: "https", Host: "model.example", Path: "/v1/chat/completions"}}).WithContext(context.Background())
	to := (&http.Request{URL: &url.URL{Scheme: "https", Host: "other.example", Path: "/v1/chat/completions"}}).WithContext(context.Background())
	if err := pol.CheckRedirect(to, []*http.Request{from}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("cross-origin redirect: %v, want ErrUseLastResponse", err)
	}
	same := (&http.Request{URL: &url.URL{Scheme: "https", Host: "model.example", Path: "/v2/chat/completions"}}).WithContext(context.Background())
	if err := pol.CheckRedirect(same, []*http.Request{from}); err != nil {
		t.Fatalf("same-origin redirect: %v", err)
	}
}

package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func hostPort(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// GHSA-39w9: the connection test used to send a real request to any base_url and
// follow redirects without an address check. A plain loopback target must be
// refused before anything is dialled.
func TestLLMTestRefusesPrivateEndpoint(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(srv.Close)

	s := &Server{}
	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "anthropic", "model": "m", "base_url": srv.URL, "api_key": "k", "streaming": false,
	})
	if resp["ok"] != false || hits.Load() != 0 {
		t.Fatalf("loopback endpoint reached: resp=%v hits=%d", resp, hits.Load())
	}
	if msg, _ := resp["error"].(string); !strings.Contains(msg, "not allowed") {
		t.Fatalf("want an address refusal, got %q", msg)
	}
}

func TestLLMTestAllowsListedPrivateEndpoint(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv(LLMPrivateEndpointsEnv, hostPort(t, srv.URL))

	s := &Server{}
	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "anthropic", "model": "m", "base_url": srv.URL, "api_key": "k", "streaming": false,
	})
	if resp["ok"] != true || hits.Load() != 1 {
		t.Fatalf("allow-listed endpoint did not work: resp=%v hits=%d", resp, hits.Load())
	}
}

// A redirect to another origin must be validated as a new target: an
// allow-listed endpoint cannot bounce the request into an unlisted address.
func TestLLMTestRefusesRedirectToUnlistedTarget(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
	}))
	t.Cleanup(target.Close)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/messages", http.StatusFound)
	}))
	t.Cleanup(origin.Close)
	t.Setenv(LLMPrivateEndpointsEnv, hostPort(t, origin.URL))

	s := &Server{}
	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "anthropic", "model": "m", "base_url": origin.URL, "api_key": "k", "streaming": false,
	})
	if resp["ok"] != false || targetHits.Load() != 0 {
		t.Fatalf("redirect target reached: resp=%v hits=%d", resp, targetHits.Load())
	}
}

// The model request path must not inherit an environment proxy: the dial guard
// would then check the proxy address instead of the configured target.
func TestLLMTestNeverReadsProxyEnvironment(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv(LLMPrivateEndpointsEnv, hostPort(t, srv.URL))

	s := &Server{}
	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "anthropic", "model": "m", "base_url": srv.URL, "api_key": "k", "streaming": false,
	})
	if resp["ok"] != true || hits.Load() != 1 || proxyHits.Load() != 0 {
		t.Fatalf("environment proxy used: resp=%v endpoint=%d proxy=%d", resp, hits.Load(), proxyHits.Load())
	}
}

func TestLLMTestRefusesSocks5Proxy(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{}
	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "anthropic", "model": "m", "base_url": "https://api.example.com", "api_key": "k",
		"proxy": "socks5://127.0.0.1:9050", "streaming": false,
	})
	if resp["ok"] != false {
		t.Fatalf("a SOCKS5 proxy must be refused (the guard cannot see the destination): %v", resp)
	}
	if msg, _ := resp["error"].(string); !strings.Contains(msg, "http or https") {
		t.Fatalf("want a scheme refusal, got %q", msg)
	}
}

// GHSA-7w8h, at the handler: the model-list URL must go through the guard.
func TestLLMModelsRefusesPrivateEndpoint(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(srv.Close)

	s := &Server{}
	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai", "base_url": srv.URL, "api_key": "k",
	})
	if resp["ok"] != false || hits.Load() != 0 {
		t.Fatalf("loopback model endpoint reached: resp=%v hits=%d", resp, hits.Load())
	}
}

func TestLLMModelsAllowsListedPrivateEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/models" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"model-a"},{"id":"model-b"}]}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv(LLMPrivateEndpointsEnv, hostPort(t, srv.URL))

	s := &Server{}
	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai", "base_url": srv.URL, "api_key": "k",
	})
	if resp["ok"] != true {
		t.Fatalf("allow-listed model endpoint failed: %v", resp)
	}
	models, _ := resp["models"].([]any)
	if len(models) != 2 || models[0] != "model-a" {
		t.Fatalf("models = %v", resp["models"])
	}
}

// A non-200 answer must not echo the upstream body: echoing it would let the
// caller read what any host the endpoint can reach answers.
func TestLLMModelsErrorDoesNotEchoBody(t *testing.T) {
	const secret = "metadata-service-banner-do-not-echo"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(secret))
	}))
	t.Cleanup(srv.Close)
	t.Setenv(LLMPrivateEndpointsEnv, hostPort(t, srv.URL))

	s := &Server{}
	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai", "base_url": srv.URL, "api_key": "k",
	})
	msg, _ := resp["error"].(string)
	if resp["ok"] != false || strings.Contains(msg, secret) {
		t.Fatalf("upstream body echoed: %v", resp)
	}
	if !strings.Contains(msg, "500") {
		t.Fatalf("the status should still be reported, got %q", msg)
	}
}

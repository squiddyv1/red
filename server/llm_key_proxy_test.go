package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// A saved key belongs to a route, and the route includes the egress proxy: an
// HTTP proxy can observe a plaintext gateway request even when the endpoint URL
// is unchanged, so a form-supplied proxy must not inherit the saved key.
func TestLLMTestDoesNotSendSavedKeyThroughChangedProxy(t *testing.T) {
	endpoint, endpointHits, endpointKey := keyRecorder(t)
	var proxyHits atomic.Int32
	var proxyKey atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		proxyKey.Store(r.Header.Get("x-api-key"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	t.Cleanup(proxy.Close)

	s := &Server{}
	s.allowLoopbackModels = true // the fake endpoint and proxy listen on loopback (test-only guard seam)
	s.llmCfg = agent.ConfigFrom("anthropic", "m", endpoint.URL, "saved-key", "")

	form := map[string]any{"provider": "anthropic", "model": "m", "base_url": endpoint.URL, "proxy": proxy.URL, "streaming": false}
	resp := postJSON(t, s.testLLM, "/api/llm/test", form)
	if resp["ok"] != false || proxyHits.Load() != 0 || endpointHits.Load() != 0 {
		t.Fatalf("changed proxy contacted with the saved key: %v proxy=%d endpoint=%d", resp, proxyHits.Load(), endpointHits.Load())
	}
	if msg, _ := resp["error"].(string); msg == "" {
		t.Fatalf("want an explanatory error, got %v", resp)
	}

	// An explicitly entered key may use the new route.
	form["api_key"] = "explicit-key"
	resp = postJSON(t, s.testLLM, "/api/llm/test", form)
	if resp["ok"] != true || proxyHits.Load() != 1 {
		t.Fatalf("explicit route failed: %v proxy=%d", resp, proxyHits.Load())
	}
	if k, _ := proxyKey.Load().(string); k != "explicit-key" {
		t.Fatalf("proxy saw key %q, want explicit-key", k)
	}

	// Once the saved config itself uses that proxy, the saved key applies again.
	delete(form, "api_key")
	s.llmCfg.Proxy = proxy.URL
	resp = postJSON(t, s.testLLM, "/api/llm/test", form)
	if resp["ok"] != true || proxyHits.Load() != 2 {
		t.Fatalf("saved route failed: %v proxy=%d", resp, proxyHits.Load())
	}
	if k, _ := proxyKey.Load().(string); k != "saved-key" {
		t.Fatalf("proxy saw key %q, want saved-key", k)
	}
	if k, _ := endpointKey.Load().(string); k != "" || endpointHits.Load() != 0 {
		t.Fatalf("endpoint was reached despite the proxy: hits=%d key=%q", endpointHits.Load(), k)
	}
}

// The same rule for the model-list path: resolving the stored profile must
// happen before comparing the route, so a changed proxy withholds the key.
func TestListLLMModelsDoesNotSendSavedKeyThroughChangedProxy(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		t.Skip("no postgres for this run")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	var endpointHits atomic.Int32
	var endpointAuth atomic.Value
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpointHits.Add(1)
		endpointAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o-mini"}]}`))
	}))
	t.Cleanup(endpoint.Close)
	t.Setenv(LLMPrivateEndpointsEnv, hostPort(t, endpoint.URL))

	var proxyHits atomic.Int32
	evilProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(evilProxy.Close)

	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:    "models-route-test",
		Format:  "openai",
		Model:   "gpt-4o-mini",
		BaseURL: endpoint.URL,
		APIKey:  "sk-secret-list-models-key",
		Proxy:   "",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })

	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider":   "openai",
		"base_url":   endpoint.URL,
		"proxy":      evilProxy.URL,
		"profile_id": pid,
	})
	if resp["ok"] != false || proxyHits.Load() != 0 || endpointHits.Load() != 0 {
		t.Fatalf("saved key followed a changed proxy: %v proxyHits=%d endpointHits=%d", resp, proxyHits.Load(), endpointHits.Load())
	}

	resp = postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider":   "openai",
		"base_url":   endpoint.URL,
		"profile_id": pid,
	})
	if resp["ok"] != true || endpointHits.Load() != 1 {
		t.Fatalf("stored route failed: %v endpointHits=%d", resp, endpointHits.Load())
	}
	if auth, _ := endpointAuth.Load().(string); auth != "Bearer sk-secret-list-models-key" {
		t.Fatalf("endpoint saw Authorization %q", auth)
	}
}

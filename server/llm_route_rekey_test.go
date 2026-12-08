package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// A blank api_key on a profile save keeps the stored key (db.SaveProfile). For
// every format, that key may only stay with the provider, base URL and proxy it
// was saved for: a changed route without a new key is refused and leaves the
// profile unchanged. Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestProfileRouteChangeNeedsKeyForEveryFormat(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		t.Skip("no postgres for this run")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true // the routes below are loopback addresses (test-only guard seam)

	const oldKey = "synthetic-old-key"
	for _, format := range []string{"openai", "anthropic"} {
		t.Run(format, func(t *testing.T) {
			name := fmt.Sprintf("t-rekey-%s-%d", format, time.Now().UnixNano())
			oldBase, newBase := "http://127.0.0.1:40121/old", "http://127.0.0.1:40122/new"
			oldProxy, newProxy := "http://127.0.0.1:40131", "http://127.0.0.1:40132"
			saved := &db.LLMProfile{Name: name, Format: format, Model: "test.model", BaseURL: oldBase, Proxy: oldProxy, APIKey: oldKey}
			id, err := m.pg.SaveProfile(saved)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
			post := func(base, proxy, key string) int {
				t.Helper()
				body, _ := json.Marshal(map[string]any{"id": id, "name": name, "format": format, "model": "test.model", "base_url": base, "proxy": proxy, "api_key": key, "streaming": false})
				rec := httptest.NewRecorder()
				s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
				return rec.Code
			}
			unchanged := func(what string) {
				t.Helper()
				p, err := m.pg.ProfileByID(id)
				if err != nil || p == nil || p.BaseURL != oldBase || p.Proxy != oldProxy || p.APIKey != oldKey {
					t.Fatalf("%s: refused save changed the stored profile (err %v)", what, err)
				}
			}

			if code := post(newBase, oldProxy, ""); code != http.StatusBadRequest {
				t.Fatalf("base URL change without a key: HTTP %d, want 400", code)
			}
			unchanged("base URL change")
			if code := post(oldBase, newProxy, ""); code != http.StatusBadRequest {
				t.Fatalf("proxy change without a key: HTTP %d, want 400", code)
			}
			unchanged("proxy change")
			if code := post(oldBase, "", ""); code != http.StatusBadRequest {
				t.Fatalf("proxy removal without a key: HTTP %d, want 400", code)
			}
			unchanged("proxy removal")
			if code := post(oldBase, oldProxy, ""); code != http.StatusOK {
				t.Fatalf("same route with a blank key: HTTP %d, want 200", code)
			}
			unchanged("same route")

			if code := post(newBase, newProxy, "synthetic-new-key"); code != http.StatusOK {
				t.Fatalf("route change with a new key: HTTP %d, want 200", code)
			}
			p, err := m.pg.ProfileByID(id)
			if err != nil || p == nil || p.BaseURL != newBase || p.Proxy != newProxy || p.APIKey != "synthetic-new-key" {
				t.Fatalf("route change with a new key was not stored as sent (err %v)", err)
			}
		})
	}
}

// The legacy single-provider endpoint (POST /api/llm) must not carry the
// in-memory key to a changed base URL or proxy.
func TestSetLLMKeyDoesNotFollowChangedRoute(t *testing.T) {
	s := &Server{}
	s.llmCfg = agent.ConfigFrom("anthropic", "m", "https://gw.example", "saved-key", "")
	post := func(baseURL, proxy, key string) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"provider": "anthropic", "model": "m", "base_url": baseURL, "proxy": proxy, "api_key": key,
		})
		rec := httptest.NewRecorder()
		s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", bytes.NewReader(body)))
		return rec
	}
	if rec := post("https://other.example", "", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("key followed a changed base URL: HTTP %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := post("https://gw.example", "http://127.0.0.1:3128", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("key followed a changed proxy: HTTP %d (%s)", rec.Code, rec.Body.String())
	}
}

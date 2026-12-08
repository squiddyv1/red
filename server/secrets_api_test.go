package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// No read endpoint returns a stored secret in clear, and a masked placeholder
// sent back on write never replaces the stored secret.
func TestSecretsNeverReturnedInClear(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	secrets := []string{"sk-llm-plain-0001", "mcp-env-plain-0002", "cred-plain-0003", "SECding-plain-0004", "tok-plain-0005"}
	task, err := s.m.CreateTask("secrets api", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	name := fmt.Sprintf("t-secapi-%d", time.Now().UnixNano())
	llmID, err := pg.SaveProfile(&db.LLMProfile{Name: name, Format: "openai", Model: "m", APIKey: secrets[0]})
	mcpID, err2 := pg.SaveMCP(&db.MCPServer{Name: name, Transport: "http", Env: json.RawMessage(`{"X-API-Key":"` + secrets[1] + `","EMPTY":""}`)})
	_, err3 := pg.UpsertTaskCredential(taskID, db.TaskCredentialInput{Domain: "x.example", Username: "u", Password: secrets[2]})
	chID, err4 := pg.SaveNotificationChannel(context.Background(), &db.NotificationChannel{Name: "t-secapi", Kind: "dingtalk",
		Config: json.RawMessage(`{"webhook":"https://oapi.example/send?access_token=` + secrets[4] + `","secret":"` + secrets[3] + `"}`)})
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, llmID)
		pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, mcpID)
		pg.Exec(`DELETE FROM notification_channels WHERE id=$1`, chID)
		pg.DeleteTask(taskID)
	})
	for _, e := range []error{err, err2, err3, err4} {
		if e != nil {
			t.Fatal(e)
		}
	}

	for _, path := range []string{"/api/llm/profiles", "/api/llm", "/api/mcp", "/api/notify/channels", "/api/tasks/" + task.ID + "/credentials"} {
		resp := request("GET", path, "")
		for _, sec := range secrets {
			if resp.Code != 200 || strings.Contains(resp.Body.String(), sec) {
				t.Fatalf("GET %s: HTTP %d or a secret returned in clear", path, resp.Code)
			}
		}
	}

	// MCP: echo the masked list entry back with a name change; the key survives.
	var list struct{ Servers []db.MCPServer }
	_ = json.Unmarshal(request("GET", "/api/mcp", "").Body.Bytes(), &list)
	for _, m := range list.Servers {
		if m.ID != mcpID {
			continue
		}
		if string(m.Env) != `{"EMPTY":"","X-API-Key":"__masked__"}` {
			t.Fatalf("mcp env not masked as expected: %s", m.Env)
		}
		m.Name = name + "-renamed"
		body, _ := json.Marshal(m)
		if resp := request("POST", "/api/mcp", string(body)); resp.Code != 200 {
			t.Fatalf("mcp save: HTTP %d %s", resp.Code, resp.Body.String())
		}
	}
	all, _ := pg.ListMCP()
	for _, m := range all {
		if m.ID == mcpID && !strings.Contains(string(m.Env), secrets[1]) {
			t.Fatal("masked placeholder replaced the stored MCP secret")
		}
	}
	if resp := request("POST", "/api/mcp", `{"name":"`+name+`-new","transport":"http","env":{"K":"__masked__"}}`); resp.Code != 400 {
		t.Fatalf("a placeholder with nothing stored must be refused, got HTTP %d", resp.Code)
	}

	// MCP: a masked value may not follow a destination change.
	body, _ := json.Marshal(map[string]any{
		"id": mcpID, "name": name + "-renamed", "transport": "http",
		"url": "https://elsewhere.example/mcp", "env": map[string]string{"X-API-Key": "__masked__"},
	})
	if resp := request("POST", "/api/mcp", string(body)); resp.Code != 400 || !strings.Contains(resp.Body.String(), "destination") {
		t.Fatalf("a masked env value after a url change must be refused, got HTTP %d %s", resp.Code, resp.Body.String())
	}

	// Task credential: a masked password on write is refused, the stored one kept.
	if resp := request("POST", "/api/tasks/"+task.ID+"/credentials", `{"domain":"x.example","username":"u","password":"__masked__"}`); resp.Code != 400 {
		t.Fatalf("masked credential write must be refused, got HTTP %d", resp.Code)
	}
	if creds, _ := pg.TaskCredentials(taskID); len(creds) != 1 || creds[0].Password != secrets[2] {
		t.Fatal("stored credential changed")
	}
}

// The profile list masks the proxy and reports proxy_set; the placeholder sent
// back on save keeps the stored proxy instead of storing "__masked__".
func TestLLMProfileProxyMaskedRoundTrip(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	// Profile saves pass the model URL guard: the example proxy host resolves
	// to a public address here.
	s.modelLookupIP = lookupPublic
	pg := s.m.PG()
	proxy := "http://u:llm-proxy-plain@proxy.example:3128"
	pname := fmt.Sprintf("t-secproxy-%d", time.Now().UnixNano())
	id, err := pg.SaveProfile(&db.LLMProfile{Name: pname, Format: "openai", Model: "m", APIKey: "k", Proxy: proxy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	var list struct {
		Profiles []struct {
			ID       string `json:"id"`
			Proxy    string `json:"proxy"`
			ProxySet bool   `json:"proxy_set"`
			Format   string `json:"format"`
			Model    string `json:"model"`
			Name     string `json:"name"`
		} `json:"profiles"`
	}
	if resp := request("GET", "/api/llm/profiles", ""); resp.Code != 200 {
		t.Fatal(resp.Code)
	} else if err := json.Unmarshal(resp.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range list.Profiles {
		if p.Name != pname {
			continue
		}
		found = true
		if p.Proxy != "__masked__" || !p.ProxySet {
			t.Fatalf("profile proxy = %q proxy_set=%v, want the mask and true", p.Proxy, p.ProxySet)
		}
		// Save the masked list entry back unchanged: the stored proxy survives.
		body, _ := json.Marshal(map[string]any{
			"id": id, "name": p.Name, "format": p.Format, "model": p.Model, "proxy": p.Proxy,
		})
		if resp := request("POST", "/api/llm/profiles", string(body)); resp.Code != 200 {
			t.Fatalf("save with the masked proxy: HTTP %d %s", resp.Code, resp.Body.String())
		}
	}
	if !found {
		t.Fatal("saved profile missing from the list")
	}
	got, err := pg.ProfileByID(id)
	if err != nil || got == nil || got.Proxy != proxy {
		t.Fatalf("stored proxy after a masked save = %+v (%v)", got, err)
	}
}

// GET /api/settings masks both proxies; echoing them back keeps the stored ones.
func TestSettingsProxyMaskedRoundTrip(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() {
		empty := ""
		on, backend, _, _, _ := s.m.WebSearch()
		_ = s.m.SetWebSearch(on, backend, nil, nil, &empty)
		_ = s.m.SetGlobalProxy("")
	})
	wsProxy, gpProxy := "socks5://u:ws-pass@ws.example:1080", "http://u:gp-pass@gp.example:3128"
	on, backend, _, _, _ := s.m.WebSearch()
	if err := s.m.SetWebSearch(on, backend, nil, nil, &wsProxy); err != nil {
		t.Fatal(err)
	}
	if err := s.m.SetGlobalProxy(gpProxy); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if resp := request("GET", "/api/settings", ""); resp.Code != 200 {
		t.Fatal(resp.Code)
	} else if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["web_search_proxy"] != "__masked__" || body["web_search_proxy_set"] != true ||
		body["global_proxy"] != "__masked__" || body["global_proxy_set"] != true {
		t.Fatalf("proxies not masked: %v / %v", body["web_search_proxy"], body["global_proxy"])
	}
	// The page echoes both masks back: nothing is overwritten.
	if resp := request("PUT", "/api/settings", `{"web_search_proxy":"__masked__","global_proxy":"__masked__"}`); resp.Code != 200 {
		t.Fatalf("PUT settings: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if v, _, _ := pg.GetSetting("web_search_proxy"); v != "socks5://u:ws-pass@ws.example:1080" {
		t.Fatalf("stored web search proxy changed to %q", v)
	}
	if v, _, _ := pg.GetSetting("global_proxy"); v != "http://u:gp-pass@gp.example:3128" {
		t.Fatalf("stored global proxy changed to %q", v)
	}
}

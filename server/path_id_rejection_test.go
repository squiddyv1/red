package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// malformedPathIDFixture builds a DB-backed Server so the delete handlers can be
// checked for side effects, not just for their status code.
func malformedPathIDFixture(t *testing.T) (*Server, func(method, path string) *httptest.ResponseRecorder) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping")
	}
	t.Cleanup(func() { _ = m.Close() })

	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	do := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	return s, do
}

// TestMalformedPathIDIsRejected pins that a non-numeric path id is answered with
// a 400 before any store call, instead of silently becoming id 0.
func TestMalformedPathIDIsRejected(t *testing.T) {
	_, do := malformedPathIDFixture(t)

	cases := []struct {
		name     string
		method   string
		path     string
		wantBody string
	}{
		{name: "delete mcp", method: http.MethodDelete, path: "/api/mcp/abc", wantBody: `{"error":"bad mcp id"}`},
		{name: "refresh mcp", method: http.MethodPost, path: "/api/mcp/abc/refresh", wantBody: `{"error":"bad mcp id"}`},
		{name: "mcp tools", method: http.MethodGet, path: "/api/mcp/abc/tools", wantBody: `{"error":"bad mcp id"}`},
		{name: "resource visibility", method: http.MethodGet, path: "/api/visibility/mcp/abc", wantBody: `{"error":"bad resource id"}`},
		{name: "delete profile", method: http.MethodDelete, path: "/api/llm/profiles/abc", wantBody: `{"error":"bad profile id"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(tc.method, tc.path)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want 400", rec.Code, rec.Body.String())
			}
			if got := strings.TrimSpace(rec.Body.String()); got != tc.wantBody {
				t.Fatalf("body=%s, want %s", got, tc.wantBody)
			}
		})
	}
}

// TestMalformedMCPPathIDHasNoSideEffect creates a real MCP row and proves that a
// malformed delete id leaves it in place, while a valid numeric id still works.
func TestMalformedMCPPathIDHasNoSideEffect(t *testing.T) {
	s, do := malformedPathIDFixture(t)
	pg := s.m.pg

	id, err := pg.SaveMCP(&db.MCPServer{Name: "ticket30-mcp", Transport: "stdio", Command: "echo", Enabled: false})
	if err != nil {
		t.Fatalf("save mcp: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	idStr := strconv.FormatInt(id, 10)

	if rec := do(http.MethodDelete, "/api/mcp/abc"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	servers, err := pg.ListMCP()
	if err != nil {
		t.Fatalf("list mcp: %v", err)
	}
	found := false
	for _, m := range servers {
		if m.ID == id {
			found = true
		}
	}
	if !found {
		t.Fatalf("mcp %d was deleted by a malformed path id", id)
	}

	if rec := do(http.MethodGet, "/api/mcp/"+idStr+"/tools"); rec.Code != http.StatusOK ||
		strings.TrimSpace(rec.Body.String()) != `{"tools":[]}` {
		t.Fatalf("valid tools status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/visibility/mcp/"+idStr); rec.Code != http.StatusOK ||
		strings.TrimSpace(rec.Body.String()) != `{"agents":[]}` {
		t.Fatalf("valid visibility status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodDelete, "/api/mcp/"+idStr); rec.Code != http.StatusOK ||
		strings.TrimSpace(rec.Body.String()) != `{"deleted":`+idStr+`}` {
		t.Fatalf("valid delete status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// TestMalformedProfilePathIDHasNoSideEffect proves a malformed profile delete
// leaves the profile row alone and a valid id still deletes it.
func TestMalformedProfilePathIDHasNoSideEffect(t *testing.T) {
	s, do := malformedPathIDFixture(t)
	pg := s.m.pg

	pid, err := pg.SaveProfile(&db.LLMProfile{Name: "ticket30-profile", Format: "openai", Model: "ticket30"})
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteProfile(pid) })
	pidStr := strconv.FormatInt(pid, 10)

	if rec := do(http.MethodDelete, "/api/llm/profiles/abc"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	profiles, err := pg.ListProfiles()
	if err != nil {
		t.Fatalf("list profiles: %v", err)
	}
	found := false
	for _, p := range profiles {
		if p.ID == pid {
			found = true
		}
	}
	if !found {
		t.Fatalf("profile %d was deleted by a malformed path id", pid)
	}

	if rec := do(http.MethodDelete, "/api/llm/profiles/"+pidStr); rec.Code != http.StatusOK ||
		strings.TrimSpace(rec.Body.String()) != `{"deleted":`+pidStr+`}` {
		t.Fatalf("valid delete status=%d body=%s", rec.Code, rec.Body.String())
	}
}

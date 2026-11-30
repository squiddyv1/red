package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newRequestTestHandler builds a Server with no database. These requests are all
// answered by the JSON-body decode or path-id step that runs before the first
// store call, so the store body is never reached.
func newRequestTestHandler(t *testing.T) http.Handler {
	t.Helper()
	s := &Server{m: &Manager{}, ctx: context.Background(), jwtKey: []byte("request-helper-test-key")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	h := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+tok)
		h.ServeHTTP(w, r)
	})
}

// TestRequestContractThroughHandlers pins the observable behavior of the inline
// body-decode and path-id blocks before they move into shared helpers: status
// code and exact response body for valid JSON, malformed JSON, an empty body, an
// over-limit body and a non-numeric path id.
func TestRequestContractThroughHandlers(t *testing.T) {
	h := newRequestTestHandler(t)
	cases := []struct {
		name     string
		method   string
		path     string
		body     string
		wantCode int
		wantBody string
	}{
		{
			name:   "malformed json",
			method: http.MethodPost, path: "/api/workspace/write", body: `{"path":`,
			wantCode: 400, wantBody: `{"error":"unexpected EOF"}`,
		},
		{
			name:   "empty body",
			method: http.MethodPost, path: "/api/workspace/write", body: ``,
			wantCode: 400, wantBody: `{"error":"EOF"}`,
		},
		{
			name:   "valid json",
			method: http.MethodPost, path: "/api/workspace/mkdir", body: `{"path":""}`,
			wantCode: 400, wantBody: `{"error":"invalid path"}`,
		},
		{
			name:   "limited decode valid json",
			method: http.MethodPost, path: "/api/tasks/category/batch",
			body:     `{"task_ids":["1"],"category_id":0}`,
			wantCode: 400,
			wantBody: `{"error":"invalid task category id"}`,
		},
		{
			name:   "limited decode malformed json",
			method: http.MethodPost, path: "/api/tasks/category/batch", body: `{"task_ids":`,
			wantCode: 400, wantBody: `{"error":"unexpected EOF"}`,
		},
		{
			name:   "oversized body",
			method: http.MethodPatch, path: "/api/task-categories/1",
			body:     strings.Repeat(" ", 17<<10) + `{"name":"x"}`,
			wantCode: http.StatusRequestEntityTooLarge,
			wantBody: `{"error":"request body too large"}`,
		},
		{
			name:   "bad path id",
			method: http.MethodPatch, path: "/api/task-categories/abc", body: `{"name":"x"}`,
			wantCode: 400, wantBody: `{"error":"bad task category id"}`,
		},
		{
			name:   "bad path id on delete",
			method: http.MethodDelete, path: "/api/task-categories/abc",
			wantCode: 400, wantBody: `{"error":"bad task category id"}`,
		},
		{
			name:   "bad archive path id",
			method: http.MethodGet, path: "/api/task-archives/abc",
			wantCode: 400, wantBody: `{"error":"invalid archive id"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if got, want := rec.Body.String(), tc.wantBody+"\n"; got != want {
				t.Fatalf("body = %q, want %q", got, want)
			}
		})
	}
}

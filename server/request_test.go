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

type requestProbe struct {
	Name string `json:"name"`
}

func TestDecodeJSON(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantOK   bool
		wantCode int
		wantBody string
	}{
		{name: "valid", body: `{"name":"x"}`, wantOK: true},
		{name: "malformed", body: `{"name":`, wantCode: 400, wantBody: `{"error":"unexpected EOF"}`},
		{name: "empty", body: ``, wantCode: 400, wantBody: `{"error":"EOF"}`},
		{name: "wrong type", body: `{"name":5}`, wantCode: 400,
			wantBody: `{"error":"json: cannot unmarshal number into Go struct field requestProbe.name of type string"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			var dst requestProbe
			ok := decodeJSON(rec, httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(tc.body)), &dst)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			want := tc.wantBody
			if want != "" {
				want += "\n"
			}
			if got := rec.Body.String(); got != want {
				t.Fatalf("body = %q, want %q", got, want)
			}
			if tc.wantCode != 0 && rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
		})
	}
}

func TestDecodeJSONLimit(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		limit    int64
		msg      string
		wantOK   bool
		wantCode int
		wantBody string
	}{
		{name: "valid", body: `{"name":"x"}`, limit: 16 << 10, msg: "request body too large", wantOK: true},
		{name: "malformed", body: `{"name":`, limit: 16 << 10, msg: "request body too large",
			wantCode: 400, wantBody: `{"error":"unexpected EOF"}`},
		{name: "empty", body: ``, limit: 16 << 10, msg: "request body too large",
			wantCode: 400, wantBody: `{"error":"EOF"}`},
		{name: "too large", body: strings.Repeat(" ", 16<<10+1) + `{"name":"x"}`,
			limit: 16 << 10, msg: "request body too large",
			wantCode: http.StatusRequestEntityTooLarge, wantBody: `{"error":"request body too large"}`},
		{name: "too large per-site message", body: strings.Repeat(" ", 16<<10+1) + `{"name":"x"}`,
			limit: 16 << 10, msg: "Request body too large",
			wantCode: http.StatusRequestEntityTooLarge, wantBody: `{"error":"Request body too large"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			var dst requestProbe
			ok := decodeJSONLimit(rec, httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(tc.body)), &dst, tc.limit, tc.msg)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			want := tc.wantBody
			if want != "" {
				want += "\n"
			}
			if got := rec.Body.String(); got != want {
				t.Fatalf("body = %q, want %q", got, want)
			}
			if tc.wantCode != 0 && rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
		})
	}
}

func TestPathID(t *testing.T) {
	cases := []struct {
		name     string
		value    string
		msg      string
		wantID   int64
		wantOK   bool
		wantCode int
		wantBody string
	}{
		{name: "valid", value: "42", msg: "bad rule id", wantID: 42, wantOK: true},
		{name: "bad", value: "abc", msg: "bad rule id", wantCode: 400, wantBody: `{"error":"bad rule id"}`},
		{name: "zero passes through", value: "0", msg: "bad rule id", wantOK: true},
		{name: "negative passes through", value: "-5", msg: "bad rule id", wantID: -5, wantOK: true},
		{name: "other message", value: "abc", msg: "invalid archive id", wantCode: 400,
			wantBody: `{"error":"invalid archive id"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/x", nil)
			r.SetPathValue("id", tc.value)
			rec := httptest.NewRecorder()
			got, ok := pathID(rec, r, "id", tc.msg)
			if ok != tc.wantOK || (ok && got != tc.wantID) {
				t.Fatalf("pathID = (%d, %v), want (%d, %v)", got, ok, tc.wantID, tc.wantOK)
			}
			want := tc.wantBody
			if want != "" {
				want += "\n"
			}
			if rec.Body.String() != want || (tc.wantCode != 0 && rec.Code != tc.wantCode) {
				t.Fatalf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), tc.wantCode, want)
			}
		})
	}
}

func TestPathIDPositive(t *testing.T) {
	cases := []struct {
		value    string
		wantOK   bool
		wantCode int
		wantBody string
	}{
		{value: "42", wantOK: true},
		{value: "0", wantCode: 400, wantBody: `{"error":"bad finding id"}`},
		{value: "-5", wantCode: 400, wantBody: `{"error":"bad finding id"}`},
		{value: "abc", wantCode: 400, wantBody: `{"error":"bad finding id"}`},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/x", nil)
			r.SetPathValue("id", tc.value)
			rec := httptest.NewRecorder()
			_, ok := pathIDPositive(rec, r, "id", "bad finding id")
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			want := tc.wantBody
			if want != "" {
				want += "\n"
			}
			if rec.Body.String() != want || (tc.wantCode != 0 && rec.Code != tc.wantCode) {
				t.Fatalf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), tc.wantCode, want)
			}
		})
	}
}

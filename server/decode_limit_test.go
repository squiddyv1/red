package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// padReader emits head, then pad spaces, then tail. It builds an over-cap body
// without allocating the cap in memory: the middleware and decode read it in
// chunks until MaxBytesReader reports the limit.
type padReader struct {
	head, tail []byte
	pad        int64
}

func (r *padReader) Read(p []byte) (int, error) {
	if len(r.head) > 0 {
		n := copy(p, r.head)
		r.head = r.head[n:]
		return n, nil
	}
	if r.pad > 0 {
		n := len(p)
		if int64(n) > r.pad {
			n = int(r.pad)
		}
		for i := 0; i < n; i++ {
			p[i] = ' '
		}
		r.pad -= int64(n)
		return n, nil
	}
	if len(r.tail) > 0 {
		n := copy(p, r.tail)
		r.tail = r.tail[n:]
		return n, nil
	}
	return 0, io.EOF
}

// overCapJSON is a syntactically valid JSON object whose string value pushes the
// body past the cap.
func overCapJSON(pad int64) io.Reader {
	return &padReader{head: []byte(`{"x":"`), pad: pad, tail: []byte(`"}`)}
}

func TestDecodeJSONAcceptsSmallBody(t *testing.T) {
	rec := httptest.NewRecorder()
	var v requestProbe
	if !decodeJSON(rec, httptest.NewRequest(http.MethodPost, "/", new(bodyReader)), &v) {
		t.Fatalf("small body refused: %d %s", rec.Code, rec.Body.String())
	}
}

// bodyReader is a JSON body small enough to pass every cap.
type bodyReader struct{ done bool }

func (b *bodyReader) Read(p []byte) (int, error) {
	if b.done {
		return 0, io.EOF
	}
	b.done = true
	return copy(p, `{"name":"ok"}`), nil
}

func TestDecodeJSONCapsBody(t *testing.T) {
	rec := httptest.NewRecorder()
	var v map[string]string
	if decodeJSON(rec, httptest.NewRequest(http.MethodPost, "/", overCapJSON(maxJSONRequestBytes)), &v) {
		t.Fatal("body over the cap was accepted")
	}
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d body=%s, want 413", rec.Code, rec.Body.String())
	}
}

// A handler that decodes r.Body directly (about 30 of them) must still answer
// 413 for an oversized non-multipart body.
func TestRawJSONBodyOverTheCapIs413(t *testing.T) {
	h := limitRequestBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v map[string]string
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, v)
	}))

	small := httptest.NewRecorder()
	h.ServeHTTP(small, httptest.NewRequest(http.MethodPost, "/", new(bodyReader)))
	if small.Code != 200 {
		t.Fatalf("small body status=%d body=%s", small.Code, small.Body.String())
	}

	large := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", overCapJSON(maxJSONRequestBytes))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(large, req)
	if large.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d body=%s, want 413", large.Code, large.Body.String())
	}
}

// Labelling a JSON body multipart used to skip the body middleware entirely.
// It now gets the upload-sized cap.
func TestMultipartLabelDoesNotUncapTheBody(t *testing.T) {
	var readErr error
	h := limitRequestBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	r := httptest.NewRequest(http.MethodPost, "/", &padReader{pad: maxUploadRequestBytes + 1})
	r.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	h.ServeHTTP(httptest.NewRecorder(), r)
	var tooLarge *http.MaxBytesError
	if !errors.As(readErr, &tooLarge) || tooLarge.Limit != maxUploadRequestBytes {
		t.Fatalf("read err=%v, want MaxBytesError at %d", readErr, maxUploadRequestBytes)
	}
}

// The multipart cap must not refuse a real upload: it is the largest limit an
// upload handler sets.
func TestMultipartCapCoversEveryUploadHandler(t *testing.T) {
	for name, limit := range map[string]int64{
		"workspace upload": maxWorkspaceUpload,
		"chat upload":      maxChatUpload,
		"skill zip":        maxSkillZipBytes,
	} {
		if limit > maxUploadRequestBytes {
			t.Fatalf("%s limit %d exceeds maxUploadRequestBytes %d: real uploads would be refused", name, limit, maxUploadRequestBytes)
		}
	}
}

// insertAssets decoded with json.NewDecoder directly, so a multipart label made
// it uncapped. It now applies the JSON cap before touching the database.
func TestInsertAssetsCapsMultipartBody(t *testing.T) {
	s := &Server{m: &Manager{}}
	h := limitRequestBody(http.HandlerFunc(s.insertAssets))

	large := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/assets", overCapJSON(maxJSONRequestBytes))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	h.ServeHTTP(large, req)
	if large.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d body=%s, want 413", large.Code, large.Body.String())
	}

	small := httptest.NewRecorder()
	ok := httptest.NewRequest(http.MethodPost, "/api/assets", new(bodyReader))
	ok.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	h.ServeHTTP(small, ok)
	if small.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s, want 503 without a store", small.Code, small.Body.String())
	}
}

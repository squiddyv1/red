package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

// maxJSONRequestBytes is the default JSON body cap: decodeJSON applies it and
// limitRequestBody applies it to every non-multipart request, so a handler that
// decodes r.Body directly is bounded too. A handler's own smaller
// MaxBytesReader still wins, because it sits inside this one.
const maxJSONRequestBytes = 32 << 20

// maxUploadRequestBytes caps any request that declares a multipart content
// type. It is the largest limit an upload handler sets (the workspace upload),
// so no real upload is refused, while a handler that decodes JSON straight from
// r.Body cannot be handed an unbounded body just by labelling it multipart.
const maxUploadRequestBytes = maxWorkspaceUpload

// decodeJSON decodes a JSON request body into dst, writing the decode error as a
// 400 exactly as the hand-written call sites did. A body over
// maxJSONRequestBytes is answered with 413 instead.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONRequestBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if err == nil {
		return true
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		return false
	}
	writeErr(w, http.StatusBadRequest, err.Error())
	return false
}

// limitedBody records a MaxBytesError while the body is read, so a handler that
// answers 400 for that read can be answered as 413 instead.
type limitedBody struct {
	io.ReadCloser
	tooLarge bool
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		b.tooLarge = true
	}
	return n, err
}

// bodyLimitWriter rewrites a 400 written after the body cap was hit into 413.
type bodyLimitWriter struct {
	http.ResponseWriter
	tooLarge func() bool
}

func (b *bodyLimitWriter) WriteHeader(code int) {
	if code == http.StatusBadRequest && b.tooLarge != nil && b.tooLarge() {
		code = http.StatusRequestEntityTooLarge
	}
	b.ResponseWriter.WriteHeader(code)
}

// Flush keeps server-sent event handlers working through the wrapper.
func (b *bodyLimitWriter) Flush() {
	if f, ok := b.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (b *bodyLimitWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

// limitRequestBody caps every request body: multipart-labelled requests get the
// upload-sized cap, everything else the JSON cap. Wrapping the writer lets a
// raw json.NewDecoder call site keep answering 400 while the response still
// becomes 413 for an oversized body.
func limitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		if isMultipart(r) {
			r.Body = http.MaxBytesReader(w, r.Body, maxUploadRequestBytes)
			next.ServeHTTP(w, r)
			return
		}
		body := &limitedBody{ReadCloser: http.MaxBytesReader(w, r.Body, maxJSONRequestBytes)}
		r.Body = body
		next.ServeHTTP(&bodyLimitWriter{ResponseWriter: w, tooLarge: func() bool { return body.tooLarge }}, r)
	})
}

// isMultipart reports whether the request declares a multipart content type.
// The body is not examined: a client that simply labels a JSON body multipart
// still reaches the upload-sized cap rather than no cap at all.
func isMultipart(r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	return strings.HasPrefix(media, "multipart/")
}

// decodeJSONLimit is decodeJSON with a request-body cap. A body over limit is
// answered with 413 and tooLargeMsg; every other decode error keeps the plain
// 400 text.
func decodeJSONLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64, tooLargeMsg string) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	err := json.NewDecoder(r.Body).Decode(dst)
	if err == nil {
		return true
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeErr(w, http.StatusRequestEntityTooLarge, tooLargeMsg)
	} else {
		writeErr(w, http.StatusBadRequest, err.Error())
	}
	return false
}

// pathID parses the named path value as an int64 and writes 400 with msg when it
// is not numeric. Like pathInt it does not reject zero or negative values.
func pathID(w http.ResponseWriter, r *http.Request, name, msg string) (int64, bool) {
	n, ok := pathInt(r, name)
	if !ok {
		writeErr(w, http.StatusBadRequest, msg)
		return 0, false
	}
	return n, true
}

// pathIDPositive is pathID for the sites that additionally require a positive id.
func pathIDPositive(w http.ResponseWriter, r *http.Request, name, msg string) (int64, bool) {
	n, ok := pathInt(r, name)
	if !ok || n <= 0 {
		writeErr(w, http.StatusBadRequest, msg)
		return 0, false
	}
	return n, true
}

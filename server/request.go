package server

import (
	"encoding/json"
	"errors"
	"net/http"
)

// decodeJSON decodes a JSON request body into dst, writing the decode error as a
// 400 exactly as the hand-written call sites did.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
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

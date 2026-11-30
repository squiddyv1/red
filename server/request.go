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

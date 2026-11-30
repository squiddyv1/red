package agent

// Shared array-or-single execution for the batch write tools (C6): a tool accepts
// either a top-level item (single mode) or an items array (batch mode). The array
// wins when non-empty; otherwise the single item is applied as a one-element batch.
// Failed items leave a zero value in the result slice (so ids stay aligned with the
// input) and are reported under their decimal index.

import (
	"strconv"

	actool "github.com/Autumn-27/norma/tool"
)

// batchRun is the collected outcome of one applyBatch call.
type batchRun[T any, R any] struct {
	items []T
	vals  []R
	errs  map[string]string
	batch bool
}

// applyBatch runs fn over every element of array, or over single when the array is
// empty.
func applyBatch[T any, R any](array []T, single T, fn func(T) (R, error)) batchRun[T, R] {
	run := batchRun[T, R]{items: array, batch: len(array) > 0, errs: map[string]string{}}
	if !run.batch {
		run.items = []T{single}
	}
	run.vals = make([]R, len(run.items))
	for i, item := range run.items {
		v, err := fn(item)
		if err != nil {
			run.errs[strconv.Itoa(i)] = err.Error()
			continue
		}
		run.vals[i] = v
	}
	return run
}

// succeeded reports whether item i was applied without error.
func (r batchRun[T, R]) succeeded(i int) bool {
	_, failed := r.errs[strconv.Itoa(i)]
	return !failed
}

// createdAny reports whether at least one item was applied without error.
func (r batchRun[T, R]) createdAny() bool {
	for i := range r.items {
		if r.succeeded(i) {
			return true
		}
	}
	return false
}

// values returns the successful values in input order; nil when none succeeded.
func (r batchRun[T, R]) values() []R {
	var out []R
	for i := range r.items {
		if r.succeeded(i) {
			out = append(out, r.vals[i])
		}
	}
	return out
}

// batchIDsText renders the shared response of the id-returning batch tools: single
// mode keeps its legacy one-line text (built from the id), batch mode returns
// {"ids":[...],"errors":{...}}.
func batchIDsText[T any](r batchRun[T, int64], singleText func(int64) string) (actool.Result, error) {
	if !r.batch {
		if e, failed := r.errs["0"]; failed {
			return actool.Errorf(e), nil
		}
		return actool.Text(singleText(r.vals[0])), nil
	}
	out := map[string]any{"ids": r.vals}
	if len(r.errs) > 0 {
		out["errors"] = r.errs
	}
	return jsonResult(out)
}

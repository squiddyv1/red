package server

// batchItemResult is the per-item envelope shared by batch endpoints: the id the
// caller sent, whether its operation succeeded and, when it did not, why.
// Endpoints whose items carry extra fields (control's status/queued, archive's
// queued/archive_id) keep their own struct with the same leading fields so the
// JSON wire format stays byte-identical, but reuse runBatch for the loop.
type batchItemResult[ID any] struct {
	ID    ID     `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// runBatch applies op to every requested id in order and collects one result per
// id. It never short-circuits: batch endpoints report a per-item outcome for
// both successes and failures.
func runBatch[ID any, R any](ids []ID, op func(ID) R) []R {
	items := make([]R, 0, len(ids))
	for _, id := range ids {
		items = append(items, op(id))
	}
	return items
}

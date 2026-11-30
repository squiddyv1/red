package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// findingDuplicateReviewDTO is one pending duplicate review with both findings
// fully resolved for display.
type findingDuplicateReviewDTO struct {
	ID        string     `json:"id"`
	TaskID    string     `json:"task_id,omitempty"`
	Score     float64    `json:"score"`
	Reason    string     `json:"reason"`
	CreatedAt string     `json:"created_at"`
	Primary   FindingDTO `json:"primary"`
	Duplicate FindingDTO `json:"duplicate"`
}

// findingDuplicates serves the operator prompt above the findings lists.
// task_id scopes to one task; omitted/0 returns every pending review.
func (s *Server) findingDuplicates(w http.ResponseWriter, r *http.Request) {
	taskID := int64(atoiDefault(r.URL.Query().Get("task_id"), 0))
	reviews, err := s.m.pg.ListPendingFindingDuplicates(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]findingDuplicateReviewDTO, 0, len(reviews))
	for _, review := range reviews {
		primary, err := s.m.pg.GetFinding(review.PrimaryFindingID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		duplicate, err := s.m.pg.GetFinding(review.DuplicateFindingID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		// A finding may disappear between the review query and this lookup; the
		// review is then stale and must not surface.
		if primary == nil || duplicate == nil {
			continue
		}
		assets := s.resolveAssetIDs(append(append([]int64{}, primary.AssetIDs...), duplicate.AssetIDs...))
		item := findingDuplicateReviewDTO{
			ID:        i64s(review.ID),
			Score:     review.Score,
			Reason:    review.Reason,
			CreatedAt: rfc3339(review.CreatedAt),
			Primary:   findingFromDB(primary, assets),
			Duplicate: findingFromDB(duplicate, assets),
		}
		if review.TaskID > 0 {
			item.TaskID = i64s(review.TaskID)
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// resolveFindingDuplicate consolidates or permanently keeps both findings.
func (s *Server) resolveFindingDuplicate(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad review id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "Request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		}
		return
	}
	switch strings.TrimSpace(req.Action) {
	case "consolidate":
		resolution, err := s.m.pg.ConsolidateFindingDuplicate(r.Context(), id)
		if err != nil {
			writeErr(w, findingDuplicateErrorStatus(err), err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{
			"resolved":           true,
			"action":             "consolidate",
			"primary_finding_id": i64s(resolution.PrimaryFindingID),
			"removed_finding_id": i64s(resolution.RemovedFindingID),
		})
	case "keep":
		if err := s.m.pg.DismissFindingDuplicate(id); err != nil {
			writeErr(w, findingDuplicateErrorStatus(err), err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"resolved": true, "action": "keep"})
	default:
		writeErr(w, 400, `action must be "consolidate" or "keep"`)
	}
}

// findingDuplicateErrorStatus maps review/consolidation failures onto HTTP
// status codes: gone/unknown rows are 404, state conflicts are 409.
func findingDuplicateErrorStatus(err error) int {
	switch {
	case errors.Is(err, db.ErrFindingDuplicateReviewNotFound), errors.Is(err, db.ErrFindingNotFound):
		return http.StatusNotFound
	case errors.Is(err, db.ErrFindingDuplicateReviewResolved),
		errors.Is(err, db.ErrFindingDuplicateRetestActive),
		errors.Is(err, db.ErrFindingDuplicateReviewConflict):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

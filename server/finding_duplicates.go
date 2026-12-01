package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// findingDuplicateReviewDTO is one pending duplicate review with both findings
// resolved for display.
type findingDuplicateReviewDTO struct {
	ID        string                     `json:"id"`
	TaskID    string                     `json:"task_id,omitempty"`
	Score     float64                    `json:"score"`
	Reason    string                     `json:"reason"`
	CreatedAt string                     `json:"created_at"`
	Primary   findingDuplicateFindingDTO `json:"primary"`
	Duplicate findingDuplicateFindingDTO `json:"duplicate"`
}

// findingDuplicateFindingDTO is the compact view of one side of a review that
// the operator card renders.
type findingDuplicateFindingDTO struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	VulnClass string `json:"vulnclass"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	CreatedAt string `json:"created_at"`
	Status    string `json:"status"`
}

func duplicateFindingDTO(f *db.DBFinding) findingDuplicateFindingDTO {
	status := f.Status
	if status == "" {
		status = db.FindingPending
	}
	return findingDuplicateFindingDTO{
		ID:        i64s(f.ID),
		Name:      f.Name,
		VulnClass: f.VulnClass,
		Severity:  f.Severity,
		Summary:   f.Summary,
		CreatedAt: rfc3339(f.CreatedAt),
		Status:    status,
	}
}

// findingDuplicates serves the "possible duplicate" cards above one task's
// Findings tab. task is required.
func (s *Server) findingDuplicates(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("task")), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task is required")
		return
	}
	reviews, err := s.m.pg.ListPendingFindingDuplicates(r.Context(), taskID)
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
		item := findingDuplicateReviewDTO{
			ID:        i64s(review.ID),
			Score:     review.Score,
			Reason:    review.Reason,
			CreatedAt: rfc3339(review.CreatedAt),
			Primary:   duplicateFindingDTO(primary),
			Duplicate: duplicateFindingDTO(duplicate),
		}
		if review.TaskID > 0 {
			item.TaskID = i64s(review.TaskID)
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// resolveFindingDuplicate consolidates the duplicate into the primary or keeps
// both findings.
func (s *Server) resolveFindingDuplicate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad review id")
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
		result, err := s.m.pg.ConsolidateFindingDuplicate(r.Context(), id)
		if err != nil {
			writeErr(w, findingDuplicateErrorStatus(err), err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{
			"id":                 i64s(result.ReviewID),
			"status":             db.FindingDuplicateConsolidated,
			"primary_finding_id": i64s(result.PrimaryFindingID),
		})
	case "keep":
		if err := s.m.pg.KeepFindingDuplicate(r.Context(), id); err != nil {
			writeErr(w, findingDuplicateErrorStatus(err), err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"id": i64s(id), "status": db.FindingDuplicateKeptSeparate})
	default:
		writeErr(w, http.StatusBadRequest, `action must be "consolidate" or "keep"`)
	}
}

// findingDuplicateErrorStatus maps review/consolidation failures onto HTTP
// status codes: unknown rows are 404, state conflicts are 409.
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

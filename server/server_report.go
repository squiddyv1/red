package server

import (
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, err := t.Store.ListAllByKind(db.KindFinding, 1000) // pure vulnerabilities (facts are a separate KindFact and never enter the report)
	if err != nil {
		log.Printf("[report] task=%s findings: %v", t.ID, err)
		writeErr(w, 500, "report unavailable: could not load findings, retry")
		return
	}
	// The report belongs to ONE task: count that task's assets, not the global
	// store. The previous QueryByType sweep stamped every asset in the database
	// onto every task report (a single-host DVWA run reported 146 subdomains and
	// 11 IPs borrowed from unrelated engagements).
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	counts := map[string]int{}
	if taskID > 0 {
		if c, err := s.m.Assets().CountsByTypeForTask(taskID); err == nil {
			counts = c
		}
	}
	// The exploration node payload carries only name/summary/evidence/severity/
	// vulnclass. Everything the report says about proof strength (poe level,
	// verification state and note, counterevidence, confidence rationale, both
	// evidence versions, the reporter-written body) lives on the standalone
	// findings row, joined by node_id, and one report-only query fetches all of
	// it. The findings list keeps its own lean meta query.
	//
	// A lookup failure is not an absence. The report is generated on demand and
	// can be retried, so a failed read fails loudly instead of rendering every
	// finding as "not assessed" — a database error must never become a claim
	// about the finding.
	quality := map[int64]db.FindingQuality{} // pg-less deployments have no standalone rows at all
	if s.m.pg != nil && taskID > 0 {
		var err error
		if quality, err = s.m.pg.FindingQualityByNodeID(taskID); err != nil {
			log.Printf("[report] task=%s finding quality: %v", t.ID, err)
			writeErr(w, 500, "report unavailable: the finding quality lookup failed, retry")
			return
		}
	}
	// The risk coverage ledger is only meaningful when the coverage feature is on.
	var riskCoverage *db.RiskCoverageLedger
	if t.CoverageEnabled && s.m.pg != nil && taskID > 0 {
		var err error
		if riskCoverage, err = s.m.Assets().RiskCoverageLedger(taskID); err != nil {
			log.Printf("[report] task=%s risk coverage: %v", t.ID, err)
			writeErr(w, 500, "report unavailable: the risk coverage lookup failed, retry")
			return
		}
	}
	md := report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, Quality: quality, RiskCoverage: riskCoverage,
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc is a no-op stub (GC not yet implemented in the new asset store).
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"removed": 0})
}

// registerOpsRoutes registers the audit and garbage-collection endpoints.
func (s *Server) registerOpsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/audit", s.getAudit)
	mux.HandleFunc("POST /api/gc", s.gc)
}

// registerReportRoutes registers the report endpoint.
func (s *Server) registerReportRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/report", s.getReport)
}

package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Finding duplicate review states. Like findings.status, these are validated in
// Go instead of a DB CHECK so old databases can be migrated without a
// constraint backfill.
const (
	FindingDuplicatePending      = "pending"
	FindingDuplicateConsolidated = "consolidated"
	FindingDuplicateKeptSeparate = "kept_separate"
)

// Duplicate review errors. Handlers map these to 404/409 responses.
var (
	ErrFindingDuplicateReviewNotFound = errors.New("finding duplicate review does not exist")
	ErrFindingDuplicateReviewResolved = errors.New("finding duplicate review is already resolved")
	ErrFindingDuplicateReviewConflict = errors.New("finding duplicate review cannot be resolved")
	ErrFindingDuplicateRetestActive   = errors.New("the duplicate finding has an active retest")
)

// FindingDuplicateScoreThreshold is the minimum similarity that creates an
// operator review. Below it the finding is recorded silently.
const FindingDuplicateScoreThreshold = 0.62

// FindingDuplicateReview is one pending or resolved duplicate review row.
type FindingDuplicateReview struct {
	ID                 int64
	TaskID             int64
	PrimaryFindingID   int64
	DuplicateFindingID int64
	Score              float64
	Reason             string
	Status             string
	CreatedAt          time.Time
	ResolvedAt         *time.Time
}

// DuplicateReviewNotice is embedded in the report_finding tool result so the
// agent knows a human review was queued.
type DuplicateReviewNotice struct {
	ReviewID         int64   `json:"review_id,string"`
	PrimaryFindingID int64   `json:"primary_finding_id,string"`
	Score            float64 `json:"score"`
	Reason           string  `json:"reason"`
}

// DuplicateResolution is the outcome of a consolidation.
type DuplicateResolution struct {
	PrimaryFindingID int64
	RemovedFindingID int64
}

// findingFingerprint holds the fields duplicate scoring compares.
type findingFingerprint struct {
	VulnClass string
	Name      string
	Summary   string
	AssetIDs  []int64
}

// findingDuplicateCandidate is one same-task finding loaded before the new
// finding is inserted.
type findingDuplicateCandidate struct {
	ID        int64
	CreatedAt time.Time
	findingFingerprint
}

// englishFindingStopwords is deliberately small: only high-frequency words that
// carry no vulnerability signal. Tokens shorter than two runes are dropped too.
var englishFindingStopwords = map[string]struct{}{
	"a": {}, "an": {}, "and": {}, "are": {}, "as": {}, "at": {}, "be": {},
	"but": {}, "by": {}, "for": {}, "from": {}, "has": {}, "have": {}, "in": {},
	"into": {}, "is": {}, "it": {}, "its": {}, "not": {}, "of": {}, "on": {},
	"or": {}, "that": {}, "the": {}, "this": {}, "to": {}, "via": {}, "was": {},
	"with": {},
}

// findingTokens normalizes text to lowercase Unicode letters/digits, splits on
// every other rune, drops one-rune tokens and a small English stopword set, and
// returns the distinct token set.
func findingTokens(values ...string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, value := range values {
		var current strings.Builder
		flush := func() {
			token := current.String()
			current.Reset()
			if utf8.RuneCountInString(token) < 2 {
				return
			}
			if _, stop := englishFindingStopwords[token]; stop {
				return
			}
			out[token] = struct{}{}
		}
		for _, r := range value {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				current.WriteRune(unicode.ToLower(r))
				continue
			}
			flush()
		}
		flush()
	}
	return out
}

// normalizedTokenKey renders a token set deterministically so equality checks
// are stable across map iteration order.
func normalizedTokenKey(tokens map[string]struct{}) string {
	keys := make([]string, 0, len(tokens))
	for token := range tokens {
		keys = append(keys, token)
	}
	sort.Strings(keys)
	return strings.Join(keys, " ")
}

func tokenJaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	intersection := 0
	for token := range a {
		if _, ok := b[token]; ok {
			intersection++
		}
	}
	union := len(a) + len(b) - intersection
	if union == 0 {
		return 0
	}
	return float64(intersection) / float64(union)
}

func assetIDSets(ids []int64) map[int64]struct{} {
	out := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id > 0 {
			out[id] = struct{}{}
		}
	}
	return out
}

func assetJaccard(a, b map[int64]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	shared := 0
	for id := range a {
		if _, ok := b[id]; ok {
			shared++
		}
	}
	union := len(a) + len(b) - shared
	if union == 0 {
		return 0
	}
	return float64(shared) / float64(union)
}

func sharedAssetCount(a, b map[int64]struct{}) int {
	shared := 0
	for id := range a {
		if _, ok := b[id]; ok {
			shared++
		}
	}
	return shared
}

// scoreFindingDuplicate is the deterministic similarity function behind the
// server-side duplicate check. It is pure and unit-tested independently of the
// database:
//
//   - class: exact normalized equality 0.35, token Jaccard >= 0.6 → 0.25
//   - text: name+summary token Jaccard × 0.45
//   - assets: asset-id Jaccard × 0.20
//
// A gate prevents unrelated findings from scoring just because one facet
// overlaps: the class must match (or the names/assets must match when the class
// is empty on either side). Two non-empty disjoint asset sets cap the score at
// 0.55 unless the normalized names are exactly equal.
func scoreFindingDuplicate(a, b findingFingerprint) (float64, string) {
	classTokensA := findingTokens(a.VulnClass)
	classTokensB := findingTokens(b.VulnClass)
	classA := normalizedTokenKey(classTokensA)
	classB := normalizedTokenKey(classTokensB)

	nameTokensA := findingTokens(a.Name)
	nameTokensB := findingTokens(b.Name)
	nameA := normalizedTokenKey(nameTokensA)
	nameB := normalizedTokenKey(nameTokensB)
	nameEqual := nameA != "" && nameA == nameB

	textA := findingTokens(a.Name, a.Summary)
	textB := findingTokens(b.Name, b.Summary)
	textSimilarity := tokenJaccard(textA, textB)

	assetsA := assetIDSets(a.AssetIDs)
	assetsB := assetIDSets(b.AssetIDs)
	assetsSimilarity := assetJaccard(assetsA, assetsB)
	sharedAssets := sharedAssetCount(assetsA, assetsB)

	classScore := 0.0
	classMatch := false
	classEmpty := classA == "" || classB == ""
	if !classEmpty {
		switch {
		case classA == classB:
			classScore = 0.35
			classMatch = true
		case tokenJaccard(classTokensA, classTokensB) >= 0.6:
			classScore = 0.25
			classMatch = true
		}
	}

	gated := false
	if classEmpty {
		gated = nameEqual || assetsSimilarity > 0
	} else {
		gated = classMatch && (nameEqual || textSimilarity >= 0.34 || assetsSimilarity > 0)
	}
	if !gated {
		return 0, ""
	}

	score := classScore + textSimilarity*0.45 + assetsSimilarity*0.20
	if len(assetsA) > 0 && len(assetsB) > 0 && sharedAssets == 0 && !nameEqual && score > 0.55 {
		score = 0.55
	}
	if score > 1 {
		score = 1
	}

	parts := make([]string, 0, 3)
	switch {
	case !classEmpty && classA == classB:
		parts = append(parts, fmt.Sprintf("same class (%s)", strings.TrimSpace(a.VulnClass)))
	case !classEmpty && classMatch:
		parts = append(parts, fmt.Sprintf("overlapping class (%s / %s)", strings.TrimSpace(a.VulnClass), strings.TrimSpace(b.VulnClass)))
	}
	if textSimilarity > 0 {
		parts = append(parts, fmt.Sprintf("%d%% name/summary overlap", int(math.Round(textSimilarity*100))))
	}
	if sharedAssets > 0 {
		label := "assets"
		if sharedAssets == 1 {
			label = "asset"
		}
		parts = append(parts, fmt.Sprintf("%d shared %s", sharedAssets, label))
	}
	return score, strings.Join(parts, ", ")
}

// detectFindingDuplicateTx loads up to 100 recent same-task candidates and
// returns the best match at or above the review threshold. The caller wraps it
// in a savepoint so a detection failure can never lose the finding.
func detectFindingDuplicateTx(tx *sql.Tx, in RecordFindingInput) (*findingDuplicateCandidate, float64, string, error) {
	if in.TaskID <= 0 {
		return nil, 0, "", nil
	}
	rows, err := tx.Query(`SELECT id, vulnclass, COALESCE(name,''), summary, evidence, asset_ids, created_at
FROM findings
WHERE task_id=$1 AND status NOT IN ('duplicate','ignored','false_positive')
ORDER BY created_at DESC
LIMIT 100`, in.TaskID)
	if err != nil {
		return nil, 0, "", err
	}
	defer rows.Close()

	self := findingFingerprint{VulnClass: in.VulnClass, Name: in.Name, Summary: in.Summary, AssetIDs: in.AssetIDs}
	var best *findingDuplicateCandidate
	bestScore := 0.0
	bestReason := ""
	for rows.Next() {
		candidate := &findingDuplicateCandidate{}
		var assetJSON string
		var evidence string
		if err := rows.Scan(&candidate.ID, &candidate.VulnClass, &candidate.Name, &candidate.Summary, &evidence, &assetJSON, &candidate.CreatedAt); err != nil {
			return nil, 0, "", err
		}
		_ = json.Unmarshal([]byte(assetJSON), &candidate.AssetIDs)
		score, reason := scoreFindingDuplicate(self, candidate.findingFingerprint)
		if score < FindingDuplicateScoreThreshold {
			continue
		}
		// Highest score wins; ties prefer the oldest row (smallest id).
		if best == nil || score > bestScore || (score == bestScore && candidate.ID < best.ID) {
			best = candidate
			bestScore = score
			bestReason = reason
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, "", err
	}
	if best == nil {
		return nil, 0, "", nil
	}
	return best, bestScore, bestReason, nil
}

// insertFindingDuplicateReviewTx records the pending review. ON CONFLICT keeps
// the one-review-per-new-finding invariant; a concurrent/replayed insert is a
// no-op rather than an error.
func insertFindingDuplicateReviewTx(tx *sql.Tx, taskID, primaryID, duplicateID int64, score float64, reason string) (*DuplicateReviewNotice, error) {
	notice := &DuplicateReviewNotice{}
	err := tx.QueryRow(`INSERT INTO finding_duplicate_reviews(task_id, primary_finding_id, duplicate_finding_id, score, reason, status)
VALUES(NULLIF($1,0), $2, $3, $4, $5, 'pending')
ON CONFLICT (duplicate_finding_id) DO NOTHING
RETURNING id, primary_finding_id, score, reason`,
		taskID, primaryID, duplicateID, score, reason).Scan(&notice.ReviewID, &notice.PrimaryFindingID, &notice.Score, &notice.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return notice, nil
}

// ListPendingFindingDuplicates returns pending reviews newest first. taskID 0
// means every task; a positive id scopes to that task.
func (d *DB) ListPendingFindingDuplicates(taskID int64) ([]FindingDuplicateReview, error) {
	query := `SELECT id, task_id, primary_finding_id, duplicate_finding_id, score, reason, status, created_at, resolved_at
FROM finding_duplicate_reviews
WHERE status='pending'`
	args := []any{}
	if taskID > 0 {
		query += ` AND task_id=$1`
		args = append(args, taskID)
	}
	query += ` ORDER BY created_at DESC, id DESC`
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []FindingDuplicateReview{}
	for rows.Next() {
		var review FindingDuplicateReview
		var task sql.NullInt64
		var resolved sql.NullTime
		if err := rows.Scan(&review.ID, &task, &review.PrimaryFindingID, &review.DuplicateFindingID,
			&review.Score, &review.Reason, &review.Status, &review.CreatedAt, &resolved); err != nil {
			return nil, err
		}
		if task.Valid {
			review.TaskID = task.Int64
		}
		if resolved.Valid {
			when := resolved.Time
			review.ResolvedAt = &when
		}
		out = append(out, review)
	}
	return out, rows.Err()
}

// DismissFindingDuplicate permanently keeps both findings. It never merges.
func (d *DB) DismissFindingDuplicate(reviewID int64) error {
	res, err := d.Exec(`UPDATE finding_duplicate_reviews
SET status='kept_separate', resolved_at=now()
WHERE id=$1 AND status='pending'`, reviewID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected > 0 {
		return nil
	}
	var status string
	err = d.QueryRow(`SELECT status FROM finding_duplicate_reviews WHERE id=$1`, reviewID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFindingDuplicateReviewNotFound
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: current status is %q", ErrFindingDuplicateReviewResolved, status)
}

func loadFindingDuplicateReviewTx(tx *sql.Tx, reviewID int64) (*FindingDuplicateReview, error) {
	review := &FindingDuplicateReview{}
	var task sql.NullInt64
	var resolved sql.NullTime
	err := tx.QueryRow(`SELECT id, task_id, primary_finding_id, duplicate_finding_id, score, reason, status, created_at, resolved_at
FROM finding_duplicate_reviews WHERE id=$1 FOR UPDATE`, reviewID).
		Scan(&review.ID, &task, &review.PrimaryFindingID, &review.DuplicateFindingID, &review.Score,
			&review.Reason, &review.Status, &review.CreatedAt, &resolved)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingDuplicateReviewNotFound
	}
	if err != nil {
		return nil, err
	}
	if task.Valid {
		review.TaskID = task.Int64
	}
	if resolved.Valid {
		when := resolved.Time
		review.ResolvedAt = &when
	}
	return review, nil
}

// consolidationFinding is the mutable subset of one findings row needed to
// merge a duplicate into its primary.
type consolidationFinding struct {
	ID        int64
	TaskID    int64
	NodeID    sql.NullInt64
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	Evidence  string
	Report    string
	Status    string
	AssetIDs  []int64
	CreatedAt time.Time
}

func loadConsolidationFindingTx(tx *sql.Tx, findingID int64) (*consolidationFinding, error) {
	f := &consolidationFinding{}
	var task sql.NullInt64
	var assetJSON string
	err := tx.QueryRow(`SELECT id, task_id, node_id, vulnclass, COALESCE(name,''), severity, summary, evidence,
COALESCE(report,''), COALESCE(status,'pending'), asset_ids, created_at
FROM findings WHERE id=$1 FOR UPDATE`, findingID).
		Scan(&f.ID, &task, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity, &f.Summary, &f.Evidence,
			&f.Report, &f.Status, &assetJSON, &f.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: finding %d", ErrFindingNotFound, findingID)
	}
	if err != nil {
		return nil, err
	}
	if task.Valid {
		f.TaskID = task.Int64
	}
	_ = json.Unmarshal([]byte(assetJSON), &f.AssetIDs)
	return f, nil
}

func severityRank(severity string) int {
	switch severity {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

func mergeAssetIDs(primary, duplicate []int64) []int64 {
	seen := make(map[int64]struct{}, len(primary)+len(duplicate))
	out := make([]int64, 0, len(primary)+len(duplicate))
	for _, id := range append(append([]int64{}, primary...), duplicate...) {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// updateFindingNodePayloadTx mirrors the merged row onto the primary finding
// node so the task Findings tab and exploration graph stay consistent.
func updateFindingNodePayloadTx(tx *sql.Tx, nodeID int64, merged *consolidationFinding) error {
	var raw []byte
	err := tx.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	payload := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			payload = map[string]any{}
		}
	}
	payload["summary"] = merged.Summary
	payload["name"] = merged.Name
	payload["vulnclass"] = merged.VulnClass
	payload["severity"] = merged.Severity
	evidence, _ := payload["evidence"].(map[string]any)
	if evidence == nil {
		evidence = map[string]any{}
	}
	evidence["poc"] = merged.Evidence
	payload["evidence"] = evidence
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE exploration_nodes SET payload=$2, updated_at=now() WHERE id=$1`, nodeID, string(encoded))
	return err
}

// ConsolidateFindingDuplicate merges the review's duplicate finding into the
// older (primary) row, moves evidence/traffic/anchors, and deletes the
// duplicate findings + exploration node in one transaction.
func (d *DB) ConsolidateFindingDuplicate(ctx context.Context, reviewID int64) (*DuplicateResolution, error) {
	var resolution *DuplicateResolution
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		review, err := loadFindingDuplicateReviewTx(tx, reviewID)
		if err != nil {
			return err
		}
		if review.Status != FindingDuplicatePending {
			return fmt.Errorf("%w: current status is %q", ErrFindingDuplicateReviewResolved, review.Status)
		}

		primary, err := loadConsolidationFindingTx(tx, review.PrimaryFindingID)
		if err != nil {
			return err
		}
		duplicate, err := loadConsolidationFindingTx(tx, review.DuplicateFindingID)
		if err != nil {
			return err
		}
		if primary.TaskID == 0 || duplicate.TaskID == 0 || primary.TaskID != duplicate.TaskID {
			return fmt.Errorf("%w: the two findings no longer share one task", ErrFindingDuplicateReviewConflict)
		}
		// The older row is always the primary, regardless of how the review was
		// originally ordered.
		if duplicate.CreatedAt.Before(primary.CreatedAt) ||
			(duplicate.CreatedAt.Equal(primary.CreatedAt) && duplicate.ID < primary.ID) {
			primary, duplicate = duplicate, primary
		}

		var activeRetest bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running'))`, duplicate.ID).Scan(&activeRetest); err != nil {
			return err
		}
		if activeRetest {
			return fmt.Errorf("%w: finding %d", ErrFindingDuplicateRetestActive, duplicate.ID)
		}

		merged := &consolidationFinding{
			ID:        primary.ID,
			TaskID:    primary.TaskID,
			NodeID:    primary.NodeID,
			VulnClass: primary.VulnClass,
			Name:      primary.Name,
			Severity:  primary.Severity,
			Summary:   primary.Summary,
			Evidence:  primary.Evidence,
			Report:    primary.Report,
			Status:    primary.Status,
		}
		merged.AssetIDs = mergeAssetIDs(primary.AssetIDs, duplicate.AssetIDs)
		if severityRank(duplicate.Severity) > severityRank(merged.Severity) {
			merged.Severity = duplicate.Severity
		}
		if strings.TrimSpace(merged.Name) == "" {
			merged.Name = duplicate.Name
		}
		if strings.TrimSpace(merged.VulnClass) == "" {
			merged.VulnClass = duplicate.VulnClass
		}
		if duplicate.Summary != "" && !strings.Contains(merged.Summary, duplicate.Summary) {
			if merged.Summary == "" {
				merged.Summary = duplicate.Summary
			} else {
				merged.Summary += "\n\n" + duplicate.Summary
			}
		}
		if duplicate.Evidence != "" {
			merged.Evidence += fmt.Sprintf("\n\n--- consolidated duplicate finding #%d ---\n%s", duplicate.ID, duplicate.Evidence)
		}
		if strings.TrimSpace(merged.Report) == "" {
			merged.Report = duplicate.Report
		} else if duplicate.Report != "" && !strings.Contains(merged.Report, duplicate.Report) {
			merged.Report += fmt.Sprintf("\n\n---\n\n## Consolidated duplicate finding #%d\n\n%s", duplicate.ID, duplicate.Report)
		}
		if merged.Status == FindingPending && duplicate.Status == FindingConfirmed {
			merged.Status = FindingConfirmed
		}

		assetJSON, err := json.Marshal(merged.AssetIDs)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE findings
SET asset_ids=$2, severity=$3, name=$4, vulnclass=$5, summary=$6, evidence=$7, report=$8, status=$9,
    evidence_version=evidence_version+1
WHERE id=$1`,
			merged.ID, string(assetJSON), merged.Severity, merged.Name, merged.VulnClass,
			merged.Summary, merged.Evidence, merged.Report, merged.Status); err != nil {
			return err
		}

		if merged.NodeID.Valid {
			if err := updateFindingNodePayloadTx(tx, merged.NodeID.Int64, merged); err != nil {
				return err
			}
		}
		if duplicate.NodeID.Valid && merged.NodeID.Valid && duplicate.NodeID.Int64 != merged.NodeID.Int64 {
			if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id, asset_id)
SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2
ON CONFLICT DO NOTHING`, merged.NodeID.Int64, duplicate.NodeID.Int64); err != nil {
				return err
			}
		}

		// Free snapshot collisions on the duplicate before re-parenting the rest.
		if _, err := tx.Exec(`DELETE FROM finding_traffic_bindings d
USING finding_traffic_bindings p
WHERE d.finding_id=$1 AND p.finding_id=$2 AND d.snapshot_id=p.snapshot_id`, duplicate.ID, merged.ID); err != nil {
			return err
		}
		var offset int
		if err := tx.QueryRow(`SELECT COALESCE(MAX(position)+1, 0) FROM finding_traffic_bindings WHERE finding_id=$1`, merged.ID).Scan(&offset); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE finding_traffic_bindings SET finding_id=$1, position=position+$2 WHERE finding_id=$3`, merged.ID, offset, duplicate.ID); err != nil {
			return err
		}

		if _, err := tx.Exec(`UPDATE finding_duplicate_reviews SET status=$2, resolved_at=now() WHERE id=$1`, review.ID, FindingDuplicateConsolidated); err != nil {
			return err
		}

		if _, err := tx.Exec(`DELETE FROM findings WHERE id=$1`, duplicate.ID); err != nil {
			return err
		}
		if duplicate.NodeID.Valid {
			if _, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'`, duplicate.NodeID.Int64); err != nil {
				return err
			}
		}

		resolution = &DuplicateResolution{PrimaryFindingID: merged.ID, RemovedFindingID: duplicate.ID}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return resolution, nil
}

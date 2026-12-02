package db

import "strconv"

// RelatedIntentRuns returns this exploration's OTHER intent runs that are in one
// of the given states and either target one of assetIDs themselves (intent
// anchors) or produced a Fact anchored to one of them, newest first (id DESC),
// capped at limit. It answers "who already worked the
// assets my Intent targets?" so a worker can read the earlier Run Artifacts
// instead of re-probing them. Both intents and Facts are matched through their
// exploration anchors, so a run whose Facts omitted asset_ids still counts.
func (s *ExplorationStore) RelatedIntentRuns(excludeIntentID int64, assetIDs []int64, states []string, limit int) ([]*Node, error) {
	if excludeIntentID <= 0 || len(assetIDs) == 0 || len(states) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 10
	}
	args := []any{s.expID, excludeIntentID}
	assetMarks := inPlaceholders(len(args)+1, len(assetIDs))
	for _, id := range assetIDs {
		args = append(args, id)
	}
	stateMarks := inPlaceholders(len(args)+1, len(states))
	for _, st := range states {
		args = append(args, st)
	}
	args = append(args, limit)

	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND id<>$2
  AND state IN (`+stateMarks+`)
  AND id IN (
    SELECT ia.node_id FROM exploration_anchors ia
    WHERE ia.asset_id IN (`+assetMarks+`)
    UNION
    SELECT i.id
    FROM exploration_nodes i
    JOIN exploration_edges e
      ON e.exploration_id=i.exploration_id AND e.src_id=i.id AND e.rel='yields'
    JOIN exploration_nodes f
      ON f.id=e.dst_id AND f.exploration_id=i.exploration_id AND f.kind='fact'
    JOIN exploration_anchors a ON a.node_id=f.id
    WHERE i.exploration_id=$1 AND i.kind='intent' AND i.id<>$2
      AND a.asset_id IN (`+assetMarks+`)
  )
ORDER BY id DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

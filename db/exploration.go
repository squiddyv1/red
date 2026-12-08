package db

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// ExplorationStore is a handle onto one exploration's reasoning graph + activity.
type ExplorationStore struct {
	db    *DB
	expID int64
}

// CreateExploration creates a new exploration root and returns its id.
func (d *DB) CreateExploration(description, goal string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1, $2) RETURNING id`, description, goal).Scan(&id)
	return id, err
}

// Exploration returns a handle bound to an exploration id.
func (d *DB) Exploration(id int64) *ExplorationStore { return &ExplorationStore{db: d, expID: id} }

func (s *ExplorationStore) ID() int64 { return s.expID }

// Root returns the exploration's description and goal.
func (s *ExplorationStore) Root() (description, goal string, err error) {
	var d sql.NullString
	err = s.db.QueryRow(`SELECT description, goal FROM explorations WHERE id=$1`, s.expID).Scan(&d, &goal)
	return d.String, goal, err
}

// evidenceMaxToolResults bounds the tool_result rows one evidence lookup
// examines, newest first.
const evidenceMaxToolResults = 20

// evidenceMaxToolInputs bounds the earlier tool_use rows one evidence lookup
// reads to check that the quoted lines were not the agent's own input. A
// lookup with more candidate rows refuses every result.
const evidenceMaxToolInputs = 500

// ToolResultActivityContainingEvidence returns the newest tool_result activity
// recorded for nodeID in THIS exploration whose summary or detail contains one
// of the given verbatim evidence lines, provided that none of the lines it
// contains occurs in the input of a tool call of this exploration recorded
// before it (its own call, with the same tool_use_id, included). Text the
// agent wrote into a tool's input (a heredoc, echo, printf, or a file written
// by one call and read back by another) is not an observation. echoed is true
// when a result contained a line but every such result was refused that way.
// Restricting to kind='tool_result' ensures assistant prose or thinking rows
// cannot corroborate tool_output facts.
//
// The result returned must also hold every quoted line of the evidence
// (EvidenceLinesIn), so free text cannot ride along with one real output line:
// all of them in that one result, the one recorded as provenance. incomplete
// is true when no result qualified and one that was not refused as an echo
// lacked a quoted line.
func (s *ExplorationStore) ToolResultActivityContainingEvidence(nodeID int64, lines, quoted []string) (id int64, createdAt time.Time, ok, echoed, incomplete bool, err error) {
	if nodeID <= 0 || len(lines) == 0 {
		return 0, time.Time{}, false, false, false, nil
	}
	type result struct {
		id        int64
		createdAt time.Time
		matched   []string
	}
	rows, err := s.db.Query(`SELECT id, created_at,
       array_to_string(ARRAY(SELECT line FROM unnest($3::text[]) AS line
                             WHERE strpos(COALESCE(a.detail,''), line) > 0
                                OR strpos(COALESCE(a.summary,''), line) > 0), E'\n')
FROM activity a
WHERE exploration_id=$1 AND node_id=$2 AND kind='tool_result'
  AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS line
              WHERE strpos(COALESCE(a.detail,''), line) > 0
                 OR strpos(COALESCE(a.summary,''), line) > 0)
ORDER BY id DESC LIMIT $4`, s.expID, nodeID, lines, evidenceMaxToolResults)
	if err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	var results []result
	for rows.Next() {
		var r result
		var matched string
		if err := rows.Scan(&r.id, &r.createdAt, &matched); err != nil {
			rows.Close()
			return 0, time.Time{}, false, false, false, err
		}
		r.matched = strings.Split(matched, "\n")
		results = append(results, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	if len(results) == 0 {
		return 0, time.Time{}, false, false, false, nil
	}
	inputs, complete, err := s.toolInputsQuoting(results[0].id, lines)
	if err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	if !complete {
		return 0, time.Time{}, false, true, false, nil
	}
	for _, r := range results {
		if linesInToolInputs(r.matched, inputs, r.id) {
			echoed = true
			continue
		}
		holds, err := s.ToolResultContainsQuotedLines(r.id, quoted)
		if err != nil {
			return 0, time.Time{}, false, false, false, err
		}
		if holds {
			return r.id, r.createdAt, true, false, false, nil
		}
		incomplete = true
	}
	return 0, time.Time{}, false, echoed && !incomplete, incomplete, nil
}

// evidenceWholeLineRunes is the length below which a quoted evidence line must
// equal a whole output line; agent.factEvidenceMinRunes uses the same value.
const evidenceWholeLineRunes = 12

// EvidenceLinesIn reports whether output holds every quoted line. A line is
// compared without its leading and trailing whitespace, and a blank line is
// skipped. A line of evidenceWholeLineRunes runes or more may be any part of
// the output; a shorter line ("ok", "}") must equal a whole output line, also
// trimmed, so a short fragment cannot be found inside a longer word.
func EvidenceLinesIn(output string, quoted []string) bool {
	var whole map[string]bool
	for _, q := range quoted {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if len([]rune(q)) >= evidenceWholeLineRunes {
			if !strings.Contains(output, q) {
				return false
			}
			continue
		}
		if whole == nil {
			whole = map[string]bool{}
			for line := range strings.SplitSeq(output, "\n") {
				whole[strings.TrimSpace(line)] = true
			}
		}
		if !whole[q] {
			return false
		}
	}
	return true
}

// ToolResultContainsQuotedLines reports whether activityID is a tool_result of
// THIS exploration whose detail, or else whose summary, holds every quoted
// line (EvidenceLinesIn).
func (s *ExplorationStore) ToolResultContainsQuotedLines(activityID int64, quoted []string) (bool, error) {
	var summary, detail string
	err := s.db.QueryRow(`SELECT COALESCE(summary,''), COALESCE(detail,'') FROM activity
WHERE exploration_id=$1 AND id=$2 AND kind='tool_result'`, s.expID, activityID).Scan(&summary, &detail)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return EvidenceLinesIn(detail, quoted) || EvidenceLinesIn(summary, quoted), nil
}

// toolInput is the text of a recorded tool call's input.
type toolInput struct {
	id   int64
	text string
}

// toolInputsQuoting returns the tool_use rows of this exploration recorded
// before activity beforeID that may contain one of lines: the SQL filter keeps
// a row that holds the longest run of each line's characters that JSON never
// escapes, so it cannot drop a row whose decoded input holds the line. Each
// row's text is its decoded JSON strings and its input as written. complete
// is false when more than evidenceMaxToolInputs rows qualify.
func (s *ExplorationStore) toolInputsQuoting(beforeID int64, lines []string) (inputs []toolInput, complete bool, err error) {
	anchors := make([]string, len(lines))
	for i, line := range lines {
		anchors[i] = jsonSafeRun(line)
	}
	rows, err := s.db.Query(`SELECT id, COALESCE(detail,'') FROM activity a
WHERE exploration_id=$1 AND kind='tool_use' AND id < $2
  AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS anchor WHERE strpos(COALESCE(a.detail,''), anchor) > 0)
ORDER BY id DESC LIMIT $4`, s.expID, beforeID, anchors, evidenceMaxToolInputs+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var in toolInput
		var detail string
		if err := rows.Scan(&in.id, &detail); err != nil {
			return nil, false, err
		}
		in.text = detail + "\n" + jsonStrings(detail)
		inputs = append(inputs, in)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(inputs) > evidenceMaxToolInputs {
		return nil, false, nil
	}
	return inputs, true, nil
}

// linesInToolInputs reports whether one of lines occurs in a tool input
// recorded before activity beforeID.
func linesInToolInputs(lines []string, inputs []toolInput, beforeID int64) bool {
	for _, in := range inputs {
		if in.id >= beforeID {
			continue
		}
		for _, line := range lines {
			if line != "" && strings.Contains(in.text, line) {
				return true
			}
		}
	}
	return false
}

// jsonSafeRun returns the longest run of s made of printable ASCII that no JSON
// encoder escapes (everything but " \ / < > &). Any JSON text whose decoded
// strings hold s holds that run verbatim.
func jsonSafeRun(s string) string {
	best, start := "", -1
	for i := 0; i <= len(s); i++ {
		safe := i < len(s) && s[i] >= 0x20 && s[i] < 0x7f && !strings.ContainsRune(`"\/<>&`, rune(s[i]))
		if safe && start < 0 {
			start = i
		}
		if !safe && start >= 0 {
			if i-start > len(best) {
				best = s[start:i]
			}
			start = -1
		}
	}
	return best
}

// jsonStrings returns every string value of a JSON document, one per line, or
// "" when detail is not JSON.
func jsonStrings(detail string) string {
	var v any
	if json.Unmarshal([]byte(detail), &v) != nil {
		return ""
	}
	var sb strings.Builder
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			sb.WriteString(t)
			sb.WriteByte('\n')
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return sb.String()
}

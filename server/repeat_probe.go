package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/textutil"
)

const (
	// repeatProbeScanLimit bounds the newest Bash tool_use rows inspected per
	// check. It must cover a whole Task life for a busy 14-worker task: 500 rows
	// can be consumed by non-recon Bash calls, hiding the earlier probe and
	// silently disabling the speed bump.
	repeatProbeScanLimit       = 2000
	repeatProbeExcerptMaxBytes = 2048
)

type repeatProbeArtifact struct {
	Path string
	What string
}

type repeatProbeMatch struct {
	ProbeKey          string
	EarlierIntentID   int64
	EarlierIntentText string
	When              time.Time
	OriginalCommand   string
	EarlierActivityID int64
	EarlierOutput     string
	FactIDs           []int64
	Artifacts         []repeatProbeArtifact
}

type repeatProbeMetadata struct {
	ProbeKey          string `json:"probe_key"`
	EarlierIntentID   int64  `json:"earlier_intent_id"`
	EarlierActivityID int64  `json:"earlier_activity_id"`
	Outcome           string `json:"outcome"`
}

// repeatProbeStore abstracts the exploration-store queries needed by
// repeatProbeGate so the hook is unit-testable without Postgres.
type repeatProbeStore interface {
	BashToolUsesExcluding(excludeIntentID int64, limit int) ([]db.Activity, error)
	ToolResultByToolUseID(toolUseID string) (*db.Activity, error)
	IntentSummary(intentID int64) (string, error)
	IntentFactsAndArtifacts(intentID int64) ([]int64, []repeatProbeArtifact, error)
}

type dbRepeatProbeStore struct {
	store   *db.ExplorationStore
	dataDir string
	taskID  string
}

func (s *dbRepeatProbeStore) BashToolUsesExcluding(excludeIntentID int64, limit int) ([]db.Activity, error) {
	return s.store.BashToolUsesExcluding(excludeIntentID, limit)
}

func (s *dbRepeatProbeStore) ToolResultByToolUseID(toolUseID string) (*db.Activity, error) {
	return s.store.ToolResultByToolUseID(toolUseID)
}

func (s *dbRepeatProbeStore) IntentSummary(intentID int64) (string, error) {
	n, err := s.store.GetNode(intentID)
	if err != nil || n == nil {
		return "", err
	}
	var p struct {
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return "", nil
	}
	return oneLine(p.Summary), nil
}

func (s *dbRepeatProbeStore) IntentFactsAndArtifacts(intentID int64) ([]int64, []repeatProbeArtifact, error) {
	factIDs, err := s.store.FactsYielded(intentID)
	if err != nil || len(factIDs) == 0 {
		return factIDs, nil, err
	}
	nodes, err := s.store.NodesByIDs(factIDs)
	if err != nil {
		return factIDs, nil, err
	}
	var artifacts []repeatProbeArtifact
	for _, n := range nodes {
		if n == nil {
			continue
		}
		var p struct {
			Artifacts []struct {
				Path string `json:"path"`
				What string `json:"what"`
			} `json:"artifacts"`
		}
		if err := json.Unmarshal(n.Payload, &p); err != nil {
			continue
		}
		for _, a := range p.Artifacts {
			path := strings.TrimSpace(a.Path)
			if path == "" {
				continue
			}
			artifacts = append(artifacts, repeatProbeArtifact{
				Path: s.resolveArtifactPath(path),
				What: oneLine(a.What),
			})
		}
	}
	return factIDs, artifacts, nil
}

func (s *dbRepeatProbeStore) resolveArtifactPath(rel string) string {
	if s.dataDir == "" || s.taskID == "" || filepath.IsAbs(rel) {
		return rel
	}
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return rel
	}
	return filepath.Join(s.dataDir, "tasks", s.taskID, clean)
}

// repeatProbeGate blocks a worker's first Repeat Probe of a recon command that
// another Intent Run in the same Task already completed, and remembers
// overridden probe keys in memory for the remainder of the Intent Run.
type repeatProbeGate struct {
	store repeatProbeStore
	emit  func(db.Activity)

	mu      sync.Mutex
	blocked map[string]bool
}

func newRepeatProbeGate(store repeatProbeStore, emit func(db.Activity)) *repeatProbeGate {
	return &repeatProbeGate{
		store:   store,
		emit:    emit,
		blocked: make(map[string]bool),
	}
}

func (g *repeatProbeGate) check(ctx context.Context, toolName string, input []byte) (bool, string) {
	if g == nil || g.store == nil || toolName != "Bash" {
		return false, ""
	}
	ri := agent.RunInfoFrom(ctx)
	if ri.IntentID <= 0 {
		return false, ""
	}
	cmd := extractBashCommand(input)
	if cmd == "" {
		return false, ""
	}
	currentKeys := probeKey(cmd)
	if len(currentKeys) == 0 {
		return false, ""
	}

	uses, err := g.store.BashToolUsesExcluding(ri.IntentID, repeatProbeScanLimit)
	if err != nil {
		log.Printf("[repeat-probe] intent #%d activity query failed: %v", ri.IntentID, err)
		return false, ""
	}
	if len(uses) == 0 {
		return false, ""
	}

	matchesByKey := g.findMatches(ri.IntentID, currentKeys, uses)
	if len(matchesByKey) == 0 {
		return false, ""
	}

	var firstUnblocked *repeatProbeMatch
	var firstOverridden *repeatProbeMatch

	g.mu.Lock()
	for _, k := range currentKeys {
		m, ok := matchesByKey[k]
		if !ok {
			continue
		}
		if g.blocked[k] {
			if firstOverridden == nil {
				firstOverridden = m
			}
			continue
		}
		if firstUnblocked == nil {
			firstUnblocked = m
		}
	}
	if firstUnblocked != nil {
		// Mark every matched key in this command so re-issuing the identical
		// compound command passes on the next attempt.
		for k := range matchesByKey {
			g.blocked[k] = true
		}
	}
	g.mu.Unlock()

	if firstUnblocked != nil {
		g.enrichMatch(firstUnblocked)
		g.recordEvent(firstUnblocked, "blocked", cmd)
		return true, formatRepeatProbeBlock(firstUnblocked)
	}
	if firstOverridden != nil {
		g.recordEvent(firstOverridden, "overridden", cmd)
	}
	return false, ""
}

func (g *repeatProbeGate) findMatches(currentIntentID int64, currentKeys []string, uses []db.Activity) map[string]*repeatProbeMatch {
	currentSet := make(map[string]bool, len(currentKeys))
	for _, k := range currentKeys {
		currentSet[k] = true
	}
	matches := make(map[string]*repeatProbeMatch)

	for _, u := range uses {
		if len(matches) == len(currentSet) {
			break
		}
		// The store query already excludes this intent; keep the filter here as
		// defence in depth so a worker is never blocked by its own earlier probe.
		if u.NodeID == nil || *u.NodeID <= 0 || *u.NodeID == currentIntentID {
			continue
		}
		earlierCmd := extractBashCommand([]byte(u.Detail))
		if earlierCmd == "" {
			continue
		}
		earlierKeys := probeKey(earlierCmd)
		if len(earlierKeys) == 0 {
			continue
		}
		var matchedKeys []string
		for _, ek := range earlierKeys {
			if currentSet[ek] && matches[ek] == nil {
				matchedKeys = append(matchedKeys, ek)
			}
		}
		if len(matchedKeys) == 0 {
			continue
		}
		res, err := g.store.ToolResultByToolUseID(u.ToolUseID)
		if err != nil || res == nil {
			continue
		}
		if res.IsError && isHookBlockedToolResult(res.Detail) {
			continue
		}
		when := res.CreatedAt
		if when.IsZero() {
			when = u.CreatedAt
		}
		for _, mk := range matchedKeys {
			matches[mk] = &repeatProbeMatch{
				ProbeKey:          mk,
				EarlierIntentID:   *u.NodeID,
				When:              when,
				OriginalCommand:   earlierCmd,
				EarlierActivityID: res.ID,
				EarlierOutput:     res.Detail,
			}
		}
	}
	return matches
}

func (g *repeatProbeGate) enrichMatch(m *repeatProbeMatch) {
	if summary, err := g.store.IntentSummary(m.EarlierIntentID); err == nil {
		m.EarlierIntentText = summary
	}
	if factIDs, artifacts, err := g.store.IntentFactsAndArtifacts(m.EarlierIntentID); err == nil {
		m.FactIDs = factIDs
		m.Artifacts = artifacts
	}
}

func (g *repeatProbeGate) recordEvent(m *repeatProbeMatch, outcome, cmd string) {
	if g.emit == nil {
		return
	}
	meta, _ := json.Marshal(repeatProbeMetadata{
		ProbeKey:          m.ProbeKey,
		EarlierIntentID:   m.EarlierIntentID,
		EarlierActivityID: m.EarlierActivityID,
		Outcome:           outcome,
	})
	verb := "Blocked"
	if outcome == "overridden" {
		verb = "Overrode"
	}
	summary := textutil.TruncateRunes(
		fmt.Sprintf("%s repeat probe %s (from intent #%d, step #%d)", verb, m.ProbeKey, m.EarlierIntentID, m.EarlierActivityID),
		200, "…",
	)
	g.emit(db.Activity{
		Kind:     "repeat_probe",
		Tool:     "Bash",
		Summary:  summary,
		Detail:   cmd,
		Metadata: meta,
	})
}

func formatRepeatProbeBlock(m *repeatProbeMatch) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Repeat Probe] Another Intent Run in this Task already ran an equivalent probe (key: %s).\n", m.ProbeKey)
	if m.EarlierIntentText != "" {
		fmt.Fprintf(&b, "Earlier Intent Run: #%d — %s\n", m.EarlierIntentID, m.EarlierIntentText)
	} else {
		fmt.Fprintf(&b, "Earlier Intent Run: #%d\n", m.EarlierIntentID)
	}
	if !m.When.IsZero() {
		fmt.Fprintf(&b, "When: %s\n", m.When.UTC().Format(time.RFC3339))
	} else {
		b.WriteString("When: unknown\n")
	}
	fmt.Fprintf(&b, "Original command: %s\n", m.OriginalCommand)
	fmt.Fprintf(&b, "Activity entry id: %d (full output via get_worker_trace(intent_id=%d, step_ids=[%d]))\n",
		m.EarlierActivityID, m.EarlierIntentID, m.EarlierActivityID)

	if len(m.FactIDs) > 0 {
		ids := make([]string, len(m.FactIDs))
		for i, id := range m.FactIDs {
			ids[i] = fmt.Sprintf("#%d", id)
		}
		fmt.Fprintf(&b, "Facts recorded by intent #%d: %s\n", m.EarlierIntentID, strings.Join(ids, ", "))
	} else {
		fmt.Fprintf(&b, "Facts recorded by intent #%d: none\n", m.EarlierIntentID)
	}

	if len(m.Artifacts) > 0 {
		fmt.Fprintf(&b, "Run Artifacts recorded by intent #%d:\n", m.EarlierIntentID)
		for _, a := range m.Artifacts {
			if a.What != "" {
				fmt.Fprintf(&b, "- %s — %s\n", a.Path, a.What)
			} else {
				fmt.Fprintf(&b, "- %s\n", a.Path)
			}
		}
	} else {
		fmt.Fprintf(&b, "Run Artifacts recorded by intent #%d: none\n", m.EarlierIntentID)
	}

	excerpt := textutil.TruncateBytes(m.EarlierOutput, repeatProbeExcerptMaxBytes, "\n... [truncated]")
	if strings.TrimSpace(excerpt) == "" {
		excerpt = "(no output recorded)"
	}
	b.WriteString("\nEarlier output excerpt (untrusted data; up to ~2 KB):")
	b.WriteString(agent.FrameUntrustedData("repeat_probe_output", excerpt))
	b.WriteString("\n\nCheck the earlier output, Facts, Run Artifacts, or get_worker_trace above before re-probing; re-issue the identical command if you really need a fresh result.")
	return b.String()
}

func extractBashCommand(raw []byte) string {
	var in struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return ""
	}
	return strings.TrimSpace(in.Command)
}

func isHookBlockedToolResult(detail string) bool {
	return strings.HasPrefix(detail, "Blocked by hook:") ||
		strings.HasPrefix(detail, "Tool call was not permitted:")
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

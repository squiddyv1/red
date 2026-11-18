package agent

import (
	"encoding/hex"
	"strings"
	"testing"
)

// TestPromptDedupeV1Integrity pins the one-time upgrade table: every entry points
// at a real built-in seed, carries a well-formed previous-default hash, and sits
// on a hash that differs from the new body (otherwise the migration is a no-op by
// construction and would silently fail to reach installations).
func TestPromptDedupeV1Integrity(t *testing.T) {
	seeds := BuiltinPromptSeeds()
	seeds["reporter"] = ReporterDefaultPrompt
	for _, up := range PromptDedupeV1() {
		if _, ok := seeds[up.AgentKey]; !ok {
			t.Errorf("%s: not a built-in prompt seed", up.AgentKey)
			continue
		}
		if up.Template != seeds[up.AgentKey] {
			t.Errorf("%s: upgrade template differs from the current code default", up.AgentKey)
		}
		if len(up.PreviousSHA256) != 64 {
			t.Errorf("%s: previous hash length=%d, want 64 hex chars", up.AgentKey, len(up.PreviousSHA256))
			continue
		}
		if _, err := hex.DecodeString(up.PreviousSHA256); err != nil {
			t.Errorf("%s: previous hash is not hex: %v", up.AgentKey, err)
		}
		if up.MatchesPrevious(up.Template) {
			t.Errorf("%s: previous hash equals the deduped body, upgrade would be a no-op", up.AgentKey)
		}
		if strings.TrimSpace(up.Note) == "" {
			t.Errorf("%s: upgrade needs a note for the version history", up.AgentKey)
		}
	}
}

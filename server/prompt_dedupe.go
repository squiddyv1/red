package server

import (
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// promptDedupeFlag guards the round-4A prompt dedupe: it runs once per database.
const promptDedupeFlag = "prompt_dedupe_v1"

// promptUpgradeResult says what applyPromptUpgrade did (used for logging + tests).
type promptUpgradeResult string

const (
	promptUpgraded       promptUpgradeResult = "upgraded"
	promptAlreadyCurrent promptUpgradeResult = "already-current"
	promptCustomized     promptUpgradeResult = "customized-skip"
	promptMissing        promptUpgradeResult = "missing-agent"
)

// applyPromptUpgrade replaces an agent's stored prompt with the deduped default
// ONLY when the current text still hashes to the previous default. Customized
// prompts are never touched. The new body is appended as a new agent_prompts
// version (history preserved) and current_prompt_id is repointed. Idempotent:
// when the current text already equals the new template, nothing is written.
func applyPromptUpgrade(pg *db.DB, up agent.PromptUpgrade) (promptUpgradeResult, error) {
	a, err := pg.GetAgentByKey(up.AgentKey)
	if err != nil {
		return "", err
	}
	if a == nil {
		return promptMissing, nil
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		return "", err
	}
	return applyPromptUpgradeTo(pg, a.ID, up, cur)
}

// applyPromptUpgradeTo is the DB-write half, split out so tests can drive it with
// a temporary agent and inspect the three documented outcomes directly.
func applyPromptUpgradeTo(pg *db.DB, agentID int64, up agent.PromptUpgrade, current string) (promptUpgradeResult, error) {
	if current == "" {
		return promptMissing, nil
	}
	if current == up.Template {
		return promptAlreadyCurrent, nil // fresh DB seeded with the deduped body, or a rerun
	}
	if !up.MatchesPrevious(current) {
		return promptCustomized, nil // user-edited: never overwrite
	}
	if _, err := pg.SavePrompt(agentID, up.Template, up.Note, "system"); err != nil {
		return "", err
	}
	return promptUpgraded, nil
}

// seedPromptDedupeV1 is the one-time, flag-guarded migration that carries the
// round-4A directive dedupe into existing installations. Fresh databases already
// seed the deduped bodies (seedPrompts / seedReporterAgent run first), so every
// entry reports "already-current" here and the flag is still set. An entry whose
// stored prompt no longer matches its previous-default hash was customized and is
// skipped with a log line. The flag is set only when every upgrade completed
// without error, so a transient failure retries on the next startup; the equality
// check makes that retry a no-op once applied.
func (s *Server) seedPromptDedupeV1() {
	if v, _, _ := s.m.pg.GetSetting(promptDedupeFlag); v == "true" {
		return
	}
	upgraded, skipped, failed := 0, 0, 0
	for _, up := range agent.PromptDedupeV1() {
		res, err := applyPromptUpgrade(s.m.pg, up)
		if err != nil {
			failed++
			log.Printf("[prompts] dedupe v1: %s failed: %v", up.AgentKey, err)
			continue
		}
		switch res {
		case promptUpgraded:
			upgraded++
			log.Printf("[prompts] dedupe v1: %s stored prompt upgraded to the deduped default (new version, old version kept)", up.AgentKey)
		case promptCustomized:
			skipped++
			log.Printf("[prompts] dedupe v1: %s skipped — stored prompt is customized (does not match the previous default)", up.AgentKey)
		case promptAlreadyCurrent:
			log.Printf("[prompts] dedupe v1: %s already on the deduped default", up.AgentKey)
		}
	}
	if failed == 0 {
		_ = s.m.pg.SetSetting(promptDedupeFlag, "true")
	}
	log.Printf("[prompts] dedupe v1: %d upgraded, %d customized-skipped, %d failed", upgraded, skipped, failed)
}

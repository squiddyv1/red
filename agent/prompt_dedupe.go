package agent

import (
	"crypto/sha256"
	"encoding/hex"
)

// PromptUpgrade is one equality-guarded, one-time refresh of a stored agent prompt.
//
// PreviousSHA256 pins the exact built-in default an installation may still hold.
// A stored prompt is replaced ONLY when its current text hashes to that value:
// an edited/customized prompt never matches and is left untouched. The new body
// becomes a new agent_prompts version; history is preserved.
type PromptUpgrade struct {
	AgentKey       string
	PreviousSHA256 string // hex sha256 of the pre-dedupe built-in default
	Template       string // new default body (also the code render default)
	Note           string // agent_prompts.note for the new version
}

// PromptSHA256 returns the lowercase hex sha256 of a prompt body.
func PromptSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// MatchesPrevious reports whether text is still the exact pre-upgrade default.
func (u PromptUpgrade) MatchesPrevious(text string) bool {
	return u.PreviousSHA256 != "" && PromptSHA256(text) == u.PreviousSHA256
}

// PromptDedupeV1 lists the prompts whose default body was deduplicated in round
// 4A. Only prompts that still equal the previous default are upgraded; anything a
// user edited is skipped. Agent keys whose default text did not change (goals,
// auto, mainagent, retester, assistant) are deliberately absent.
//
// The hashes pin the defaults as committed before the dedupe (agent/promptcatalog.go,
// agent/planner.go, agent/worker.go at 7438a67). Bump the map + its settings flag
// only when a future default change needs the same treatment.
func PromptDedupeV1() []PromptUpgrade {
	return []PromptUpgrade{
		{
			AgentKey:       "planner",
			PreviousSHA256: "dde52117cfdefdf9631224f2c5b0b9b6670d24a3dc6d9f40989d6135eedb4563",
			Template:       plannerDefaultTmpl,
			Note:           "dedupe v1: duplicate directives consolidated (one canonical statement per rule)",
		},
		{
			AgentKey:       "worker",
			PreviousSHA256: "f9eb99d8663f2c8cf05f1fd703fee5b3fd449f1c2a3f3540c95c0465729d64fb",
			Template:       workerDefaultTmpl,
			Note:           "dedupe v1: duplicate directives consolidated (one canonical statement per rule)",
		},
		{
			AgentKey:       "pentest",
			PreviousSHA256: "8d1d23a4215ac5db11478de80317c5a780087f044a1faae0ce6bd573bf7ab975",
			Template:       pentestDefaultTmpl,
			Note:           "dedupe v1: duplicate directives consolidated (one canonical statement per rule)",
		},
		{
			AgentKey:       "reporter",
			PreviousSHA256: "02c7f98440e1815fdaa959c74046eafc6cbfe4421d6d556f9642e5468c79ed02",
			Template:       ReporterDefaultPrompt,
			Note:           "dedupe v1: duplicate directives consolidated (one canonical statement per rule)",
		},
	}
}

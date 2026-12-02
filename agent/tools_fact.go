package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// Fact provenance written by the deterministic ingesters. record_fact does not
// expose a source to the model; these two values tag what an ingester observed
// directly (a scanner's own verdict) versus what a third party published.
const (
	factSourceToolOutput      = "tool_output"
	factSourceThirdPartyIntel = "third_party_intel"
)

// factItem is one fact of a record_fact batch/single call.
type factItem struct {
	Outcome          string            `json:"outcome"`
	Checkpoint       string            `json:"checkpoint"`
	RevisitCondition string            `json:"revisit_condition"`
	TestDimension    string            `json:"test_dimension"`
	Summary          string            `json:"summary"`
	Detail           string            `json:"detail"`
	Evidence         string            `json:"evidence"`   // one line of key evidence (command + key output lines) supporting the conclusion, for later verification
	Confidence       string            `json:"confidence"` // observed (seen directly) | inferred (inferred from phenomena)
	IntentID         json.RawMessage   `json:"intent_id"`
	AssetIDs         []json.RawMessage `json:"asset_ids"`
	// Source is set only by the deterministic ingesters (tools_ingest_*.go); it is
	// not part of the model-facing record_fact contract, so json:"-" keeps it out
	// of decoded tool input.
	Source string `json:"-"`
}

// recordOneFact writes one fact node and links it to the intent (intent→yields→fact).
// defaultIntent is the default intent for batch mode (used when this item gives no
// intent_id).
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary must not be empty")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Outcome != "" && it.Outcome != "verified" && it.Outcome != "negative" && it.Outcome != "blocked" && it.Outcome != "incomplete" {
		return 0, fmt.Errorf("invalid fact outcome")
	}
	for key, value := range map[string]string{"outcome": it.Outcome, "checkpoint": it.Checkpoint, "revisit_condition": it.RevisitCondition, "test_dimension": it.TestDimension} {
		if strings.TrimSpace(value) != "" {
			payload[key] = value
		}
	}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	if s := strings.TrimSpace(it.Source); s != "" {
		payload["source"] = s
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id must be an intent of this task (related-task intents are read-only)")
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, nil
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "Write an exploration [fact/conclusion] into the exploration graph, linked to the intent that produced it (intent_id). Used to record exploration results — both [positive conclusions] like fingerprinting/enumeration, and [negative conclusions] like 'port closed'/'parameter not injectable'/'no login entry found'.\n"+
		"⚠️Multiple observations from one exploration must be [consolidated into ONE fact], not split into many; whenever they can be merged into one fact, use one: summary = a one-sentence summary of this conclusion, detail = the related details (may contain multiple concrete items). Example: a fingerprinting intent → one fact {summary:'identified the tech stack and response characteristics of site X', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}, rather than one fact each for status code, fingerprint, and title. One intent usually produces exactly one fact; splitting too finely bloats the graph endlessly.\n"+
		"★The facts array writes several [mutually distinct] conclusions at once (each may omit intent_id, defaulting to the top-level intent_id). Returns an ids array, same length and order as facts.\n"+
		"⚠️Write only conclusions you [actually saw] in tool output — don't extrapolate. evidence and confidence keep inaccurate conclusions from polluting the graph:\n"+
		"  · evidence = [one line] of key evidence supporting this conclusion (the command + the one or two most proving output lines), **keep it brief** — details belong in detail; don't paste large output blocks here.\n"+
		"  · confidence = observed (seen directly in output) | inferred (inferred from phenomena).\n"+
		"  · **Negative conclusions** (not injectable / port closed / no entry found, etc.) state only \"observation + tentative reading\" — state what you actually saw; whether to abandon the direction is for the planner to decide globally; always provide evidence, mark inferred when the means weren't exhausted or the evidence is weak (including probed only once, looks-like), and mark observed only when truly exhausted and directly seen.",
		obj(map[string]any{
			"facts":             map[string]any{"type": "array", "description": "[use when there are several distinct conclusions] array of facts; element fields same as the top-level fields below (summary/detail/evidence/confidence/intent_id/asset_ids/outcome/checkpoint/revisit_condition/test_dimension); omitting intent_id falls back to the top-level intent_id. The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"outcome":           str("Optional: verified, negative, blocked or incomplete. A checkpoint or blocker is not goal completion."),
			"checkpoint":        str("Remaining steps and already-observed progress for incomplete work."),
			"revisit_condition": str("Concrete external prerequisite needed to revisit blocked work."),
			"test_dimension":    str("Specific dimension actually tested."),
			"summary":           str("a [one-sentence summary] of this exploration's conclusion (a condensation of detail)"),
			"intent_id":         idp("the id of the intent that produced this fact (the intent you claimed; the default for each item in batch mode)"),
			"detail":            str("details related to this fact: write all of this exploration's observations here"),
			"evidence":          str("[one line] of key evidence: the command + the one or two most proving output lines. Keep it brief; don't paste large output blocks (details go in detail)."),
			"confidence":        str("observed (seen directly in output) | inferred (inferred from phenomena). Always label negative conclusions honestly."),
			"asset_ids":         map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "related asset ids (optional, 0/1/many): which assets this fact involves"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // single mode + batch default intent_id
			}
			_ = json.Unmarshal(in, &a)
			defaultIntent := pid(a.factItem.IntentID) // top-level intent_id = batch default
			run := applyBatch(a.Facts, a.factItem, func(it factItem) (int64, error) {
				return t.recordOneFact(it, defaultIntent)
			})
			return batchIDsText(run, func(id int64) string {
				return fmt.Sprintf("fact recorded: %d", id)
			})
		})
}

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/textutil"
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
	maxFactArtifacts          = 20
	maxFactArtifactWhatRunes  = 200
)

// Fact provenance: the evidence is quoted from the intent's recorded activity,
// so a fact cannot prove a goal with text the agent wrote into a tool's input.
const (
	factProvenanceRecorded   = "recorded_activity" // evidence quoted from this intent's tool_result activity
	factProvenanceUnverified = "unverified"        // evidence is missing, echoed or otherwise uncertain
)

// factEvidenceMinRunes keeps trivial fragments (a bare tool name, "200 OK")
// from tying a fact to unrelated activity. A real evidence line quotes the
// output; a paraphrase matches nothing, which fails safe (unverified).
// factEvidenceMaxLines bounds the lookup cost of one record_fact item.
const (
	factEvidenceMinRunes = 12
	factEvidenceMaxLines = 20
)

// factArtifact is one Run Artifact pointer attached to a Fact: path is stored
// relative to the task dir (e.g. "i359/fetch_results.tsv"), and what is a
// normalized one-line description.
type factArtifact struct {
	Path string `json:"path"`
	What string `json:"what"`
}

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
	Artifacts        []factArtifact    `json:"artifacts"`
	// Source is set only by the deterministic ingesters (tools_ingest_*.go); it is
	// not part of the model-facing record_fact contract, so json:"-" keeps it out
	// of decoded tool input.
	Source string `json:"-"`
}

// normalizeArtifactWhat collapses newlines/tabs to spaces, strips all other
// control characters, trims surrounding whitespace, and caps at 200 runes.
func normalizeArtifactWhat(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return textutil.TruncateRunes(strings.TrimSpace(b.String()), maxFactArtifactWhatRunes, "…")
}

// resolveRunArtifactPath validates that rawPath points to an existing regular file
// inside <workBase>/tasks/<taskID>/i<intentID>/ after symlink evaluation and
// returns its task-relative path ("i<intentID>/...").
func resolveRunArtifactPath(workBase string, taskID, intentID int64, rawPath string) (string, error) {
	if strings.TrimSpace(workBase) == "" {
		return "", errors.New("no data directory configured for this run")
	}
	if taskID <= 0 || intentID <= 0 {
		return "", errors.New("no current intent run directory")
	}
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", errors.New("empty path")
	}
	for _, el := range strings.Split(filepath.ToSlash(p), "/") {
		if el == ".." {
			return "", errors.New("path must not contain '..'")
		}
	}
	runDir := filepath.Join(workBase, "tasks", strconv.FormatInt(taskID, 10), "i"+strconv.FormatInt(intentID, 10))
	if abs, err := filepath.Abs(runDir); err == nil {
		runDir = abs // an absolute run dir keeps absolute inputs comparable via filepath.Rel
	}
	if err := validateRunDir(workBase, runDir); err != nil {
		return "", err
	}
	realRunDir, err := filepath.EvalSymlinks(runDir)
	if err != nil {
		return "", errors.New("run directory not accessible")
	}
	var cand string
	if filepath.IsAbs(p) {
		cand = filepath.Clean(p)
	} else {
		cand = filepath.Join(realRunDir, filepath.FromSlash(p))
	}
	realCand, err := filepath.EvalSymlinks(cand)
	if err != nil {
		return "", errors.New("file not found under current run directory")
	}
	rel, err := filepath.Rel(realRunDir, realCand)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "", errors.New("path resolves outside current run directory")
	}
	fi, err := os.Stat(realCand)
	if err != nil {
		return "", errors.New("file not found")
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("path is not a regular file")
	}
	return filepath.ToSlash(filepath.Join("i"+strconv.FormatInt(intentID, 10), rel)), nil
}

func (t *ToolSet) effectiveTaskID() int64 {
	if t.taskID > 0 {
		return t.taskID
	}
	if t.ts != nil {
		if id, err := t.ts.TaskID(); err == nil && id > 0 {
			return id
		}
	}
	return 0
}

func (t *ToolSet) sanitizeFactArtifacts(in []factArtifact, factIntent int64) ([]factArtifact, []string) {
	if len(in) == 0 {
		return nil, nil
	}
	ownIntent := t.ownerNode
	if ownIntent <= 0 {
		var paths []string
		for _, a := range in {
			paths = append(paths, fmt.Sprintf("%q", a.Path))
		}
		return nil, []string{fmt.Sprintf("dropped artifact(s) %s (no current intent run dir)", strings.Join(paths, ", "))}
	}
	if factIntent > 0 && factIntent != ownIntent {
		var paths []string
		for _, a := range in {
			paths = append(paths, fmt.Sprintf("%q", a.Path))
		}
		return nil, []string{fmt.Sprintf("dropped artifact(s) %s (fact intent_id %d does not match current run intent %d)", strings.Join(paths, ", "), factIntent, ownIntent)}
	}
	taskID := t.effectiveTaskID()
	var kept []factArtifact
	var warnings []string
	for i, item := range in {
		if len(kept) >= maxFactArtifacts {
			warnings = append(warnings, fmt.Sprintf("artifact cap (%d) exceeded: dropped %d remaining entry(ies)", maxFactArtifacts, len(in)-i))
			break
		}
		rel, err := resolveRunArtifactPath(t.workBase, taskID, ownIntent, item.Path)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("dropped artifact %q (%v)", item.Path, err))
			continue
		}
		kept = append(kept, factArtifact{
			Path: rel,
			What: normalizeArtifactWhat(item.What),
		})
	}
	return kept, warnings
}

// recordOneFact writes one fact node and links it to the intent (intent→yields→fact).
// defaultIntent is the default intent for batch mode (used when this item gives no
// intent_id).
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	id, _, err := t.recordOneFactWithWarnings(it, defaultIntent)
	return id, err
}

// factEvidenceLines splits a fact's evidence into the substantive lines the
// server can look for verbatim in the intent's recorded activity.
func factEvidenceLines(evidence string) []string {
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if len([]rune(line)) < factEvidenceMinRunes || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
		if len(out) == factEvidenceMaxLines {
			break
		}
	}
	return out
}

// factQuotedLines returns every non-blank line of a fact's evidence, trimmed,
// once each. A tool_output fact is tied to a tool result only when that result
// holds all of them (db.EvidenceLinesIn). ok is false when the evidence has
// more than factEvidenceMaxLines such lines.
func factQuotedLines(evidence string) (lines []string, ok bool) {
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	return lines, len(lines) <= factEvidenceMaxLines
}

// factProvenance ties a fact's evidence to a recorded tool_result of its intent.
// Text written into a tool's input (a heredoc, echo, printf, or a file written
// by one call and read back by another) is not an observation, and every
// evidence line must be in the one result the fact is tied to. Third-party
// intel is not a tool observation and stays unverified.
func (t *ToolSet) factProvenance(source, evidence string, intent int64) (status string, activityID int64, note string) {
	if intent <= 0 || t.ts == nil {
		return factProvenanceUnverified, 0, "no intent was recorded, so no activity could corroborate the evidence"
	}
	if source == factSourceThirdPartyIntel {
		return factProvenanceUnverified, 0, "the fact describes third-party intelligence, which a tool result cannot corroborate"
	}
	lines := factEvidenceLines(evidence)
	if len(lines) == 0 {
		return factProvenanceUnverified, 0, "evidence is missing or too short to quote a recorded activity; a fact proves a goal only when its evidence is tied to one"
	}
	quoted, fits := factQuotedLines(evidence)
	if !fits {
		return factProvenanceUnverified, 0, fmt.Sprintf("evidence has more than %d lines; quote only the few output lines that prove the fact, each exactly as the tool printed it", factEvidenceMaxLines)
	}
	id, _, ok, echoed, incomplete, err := t.ts.ToolResultActivityContainingEvidence(intent, lines, quoted)
	if err != nil {
		return factProvenanceUnverified, 0, "the recorded tool activity could not be read, so the evidence is unverified"
	}
	if echoed {
		return factProvenanceUnverified, 0, "the quoted tool output also appears in the input of an earlier tool call of this task (a heredoc, echo, printf, or a file written and read back), and text written into a tool's input is not an observation; quote output the tool produced, not text it was given"
	}
	if incomplete {
		return factProvenanceUnverified, 0, "a line of the evidence is not in the recorded tool_result that holds the rest: every evidence line must quote that one tool output verbatim (a line under 12 characters must be a whole output line); put the command and any commentary in detail, not in evidence"
	}
	if !ok {
		return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded tool_result activity; quote the tool output verbatim instead of paraphrasing it"
	}
	return factProvenanceRecorded, id, ""
}

func (t *ToolSet) recordOneFactWithWarnings(it factItem, defaultIntent int64) (int64, []string, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, nil, fmt.Errorf("summary must not be empty")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Outcome != "" && it.Outcome != "verified" && it.Outcome != "negative" && it.Outcome != "blocked" && it.Outcome != "incomplete" {
		return 0, nil, fmt.Errorf("invalid fact outcome")
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, nil, fmt.Errorf("intent_id must be an intent of this task (related-task intents are read-only)")
		}
	}
	// Tie the claim to recorded work before storing it. A fact the server cannot
	// corroborate loses the authority its declared confidence implies: it is
	// stored with an unverified provenance (and inferred confidence), so
	// prove_goal refuses it even if the model labelled it observed.
	confidence := strings.TrimSpace(it.Confidence)
	prov, provActivity, provNote := t.factProvenance(it.Source, it.Evidence, intent)
	if prov == factProvenanceUnverified && strings.EqualFold(confidence, "observed") {
		confidence = "inferred"
	}
	// A fact the server has verified against a recorded tool result is an
	// observation: the model only still has to supply the label, and local
	// models omit the optional confidence field routinely.
	if confidence == "" && prov == factProvenanceRecorded {
		confidence = "observed"
	}
	payload["provenance"] = prov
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
	if confidence != "" {
		payload["confidence"] = confidence
	}
	if s := strings.TrimSpace(it.Source); s != "" {
		payload["source"] = s
	}
	if provActivity > 0 {
		payload["provenance_activity_id"] = provActivity
	}
	if provNote != "" {
		payload["provenance_note"] = provNote
	}
	artifacts, warnings := t.sanitizeFactArtifacts(it.Artifacts, intent)
	if len(artifacts) > 0 {
		payload["artifacts"] = artifacts
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, nil, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, warnings, nil
}

// runningIntent returns the intent this ToolSet is running, when it is one.
func (t *ToolSet) runningIntent() int64 {
	if t.ts == nil || t.ownerNode <= 0 {
		return 0
	}
	node, err := t.ts.GetNode(t.ownerNode)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		return 0
	}
	return node.ID
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "Write an exploration [fact/conclusion] into the exploration graph, linked to the intent that produced it (intent_id). Used to record exploration results — both [positive conclusions] like fingerprinting/enumeration, and [negative conclusions] like 'port closed'/'parameter not injectable'/'no login entry found'.\n"+
		"⚠️Multiple observations from one exploration must be [consolidated into ONE fact], not split into many; whenever they can be merged into one fact, use one: summary = a one-sentence summary of this conclusion, detail = the related details (may contain multiple concrete items). Example: a fingerprinting intent → one fact {summary:'identified the tech stack and response characteristics of site X', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}, rather than one fact each for status code, fingerprint, and title. One intent usually produces exactly one fact; splitting too finely bloats the graph endlessly.\n"+
		"★The facts array writes several [mutually distinct] conclusions at once (each may omit intent_id, defaulting to the top-level intent_id). Returns an ids array, same length and order as facts.\n"+
		"⚠️Write only conclusions you [actually saw] in tool output — don't extrapolate. evidence and confidence keep inaccurate conclusions from polluting the graph:\n"+
		"  · evidence = [one line] of key evidence supporting this conclusion: the one or two most proving output lines, copied verbatim from one tool output, **keep it brief**; the command and other details belong in detail, and large output blocks do not belong here.\n"+
		"  · confidence = observed (seen directly in output) | inferred (inferred from phenomena).\n"+
		"  · artifacts = optional Run Artifacts (file pointers inside your current run directory — never copy file contents): raw tool output, captured responses/downloads, derived data (parsed tables, extracted endpoint lists), reusable scripts/wordlists. Credentials go to save_task_credential, not here.\n"+
		"  · **Negative conclusions** (not injectable / port closed / no entry found, etc.) state only \"observation + tentative reading\" — state what you actually saw; whether to abandon the direction is for the planner to decide globally; always provide evidence, mark inferred when the means weren't exhausted or the evidence is weak (including probed only once, looks-like), and mark observed only when truly exhausted and directly seen.",
		obj(map[string]any{
			"facts":             map[string]any{"type": "array", "description": "[use when there are several distinct conclusions] array of facts; element fields same as the top-level fields below (summary/detail/evidence/confidence/intent_id/asset_ids/outcome/checkpoint/revisit_condition/test_dimension/artifacts); omitting intent_id falls back to the top-level intent_id. The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"outcome":           str("Optional: verified, negative, blocked or incomplete. A checkpoint or blocker is not goal completion."),
			"checkpoint":        str("Remaining steps and already-observed progress for incomplete work."),
			"revisit_condition": str("Concrete external prerequisite needed to revisit blocked work."),
			"test_dimension":    str("Specific dimension actually tested."),
			"summary":           str("a [one-sentence summary] of this exploration's conclusion (a condensation of detail)"),
			"intent_id":         idp("the id of the intent that produced this fact (the intent you claimed; the default for each item in batch mode)"),
			"detail":            str("details related to this fact: write all of this exploration's observations here"),
			"evidence":          str("[one line] of key evidence: the one or two most proving output lines, copied verbatim from one tool output. Keep it brief; the command and large output go in detail."),
			"confidence":        str("observed (seen directly in output) | inferred (inferred from phenomena). Always label negative conclusions honestly."),
			"asset_ids":         map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "related asset ids (optional, 0/1/many): which assets this fact involves"},
			"artifacts": map[string]any{
				"type":        "array",
				"description": "optional Run Artifacts (files in your current run dir, max 20; pointers only, never copy file content): raw tool output, captured responses/downloads, derived data (parsed tables, extracted endpoint lists), reusable scripts/wordlists. Credentials go to save_task_credential, not here.",
				"items": obj(map[string]any{
					"path": str("file path relative to your current run directory or absolute path inside it"),
					"what": str("one-line description of what this Run Artifact contains (max ~200 chars)"),
				}, "path"),
			},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // single mode + batch default intent_id
			}
			_ = json.Unmarshal(in, &a)
			defaultIntent := pid(a.factItem.IntentID) // top-level intent_id = batch default
			if defaultIntent <= 0 {
				defaultIntent = t.runningIntent()
			}
			warningsByIdx := map[int][]string{}
			idx := 0
			run := applyBatch(a.Facts, a.factItem, func(it factItem) (int64, error) {
				i := idx
				idx++
				id, warns, err := t.recordOneFactWithWarnings(it, defaultIntent)
				if len(warns) > 0 {
					warningsByIdx[i] = warns
				}
				return id, err
			})
			if !run.batch {
				if e, failed := run.errs["0"]; failed {
					return actool.Errorf(e), nil
				}
				msg := fmt.Sprintf("fact recorded: %d", run.vals[0])
				if len(warningsByIdx[0]) > 0 {
					msg += "\nwarning: " + strings.Join(warningsByIdx[0], "; ")
				}
				return actool.Text(msg), nil
			}
			out := map[string]any{"ids": run.vals}
			if len(run.errs) > 0 {
				out["errors"] = run.errs
			}
			var allWarnings []string
			for i := range run.items {
				for _, w := range warningsByIdx[i] {
					allWarnings = append(allWarnings, fmt.Sprintf("fact[%d]: %s", i, w))
				}
			}
			if len(allWarnings) > 0 {
				out["warnings"] = allWarnings
			}
			return jsonResult(out)
		})
}

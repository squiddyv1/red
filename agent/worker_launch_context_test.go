package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// launchFrameContent returns the content of the first frame for field in out and
// the nonce its message uses.
func launchFrameContent(t *testing.T, out, field string) (content, nonce string) {
	t.Helper()
	m := envelopeNonceRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no data frame in %q", out)
	}
	nonce = m[1]
	open := dataOpenPrefix + nonce + " field=" + field + "]]\n"
	i := strings.Index(out, open)
	if i < 0 {
		t.Fatalf("no %s frame in %q", field, out)
	}
	rest := out[i+len(open):]
	j := strings.Index(rest, dataClosePrefix+nonce+"]]")
	if j < 0 {
		t.Fatalf("unclosed %s frame in %q", field, out)
	}
	return rest[:j], nonce
}

func launchTestRootAsset(t *testing.T, d *db.DB, domain string) int64 {
	t.Helper()
	id, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain})
	if err != nil {
		t.Fatalf("upsert asset %s: %v", domain, err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{id}) })
	return id
}

func launchTestTask(t *testing.T, d *db.DB, desc string) *db.Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions(desc, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

// The lineage block carries the full summary/detail/evidence and Run Artifact
// pointers of the facts/findings the intent derived from, framed as data; the
// detail is truncated and missing files are marked.
func TestWorkerLaunchContextLineage(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := launchTestTask(t, d, "launch context lineage")
	store := d.Exploration(task.ExplorationID)
	workBase := t.TempDir()

	parentIntent, err := store.AddNode(db.KindIntent, map[string]any{"summary": "parent probe"}, 5, "done", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	runDir := ensureRunDir(workBase, task.ID, parentIntent)
	if err := os.WriteFile(filepath.Join(runDir, "fetch.tsv"), []byte("raw"), 0o600); err != nil {
		t.Fatal(err)
	}
	detail := strings.Repeat("D", maxLineageDetailRunes+500)
	factID, err := store.AddNode(db.KindFact, map[string]any{
		"summary":  "found the admin login",
		"detail":   detail,
		"evidence": "curl /admin -> 200 login form",
		"artifacts": []factArtifact{
			{Path: fmt.Sprintf("i%d/fetch.tsv", parentIntent), What: "raw login response"},
			{Path: fmt.Sprintf("i%d/gone.txt", parentIntent), What: "deleted capture"},
		},
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := store.AddNode(db.KindFinding, map[string]any{
		"summary":   "IDOR on /api/users",
		"vulnclass": "idor",
		"evidence":  map[string]any{"by": "worker", "poc": "GET /api/users/1 -> 200 other user"},
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "reuse the login finding"}, 5, "running", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(factID, db.RelDerivedFrom, intentID); err != nil {
		t.Fatal(err)
	}
	if err := store.Link(findingID, db.RelDerivedFrom, intentID); err != nil {
		t.Fatal(err)
	}
	intent, err := store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("GetNode: %v %v", intent, err)
	}

	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetWorkBase(workBase)
	out := renderWorkerLaunchContext(ts, intent)
	if out == "" {
		t.Fatal("expected a lineage block")
	}
	content, nonce := launchFrameContent(t, out, "intent_lineage")
	inside, outside := splitFrames(t, out, nonce)
	for _, tok := range []string{"found the admin login", "curl /admin -> 200 login form", "IDOR on /api/users", "GET /api/users/1 -> 200 other user", "raw login response"} {
		if !strings.Contains(inside, tok) || strings.Contains(outside, tok) {
			t.Errorf("lineage token %q is not only inside the frame", tok)
		}
	}
	var lineage []launchContextLineage
	if err := json.Unmarshal([]byte(content), &lineage); err != nil {
		t.Fatalf("lineage JSON: %v\n%s", err, content)
	}
	if len(lineage) != 2 {
		t.Fatalf("lineage parents = %d, want 2: %s", len(lineage), content)
	}
	fact := lineage[0]
	if fact.Kind != db.KindFact || fact.ID != factID {
		t.Fatalf("first lineage parent = %+v, want fact %d", fact, factID)
	}
	if got := len([]rune(fact.Detail)); got != maxLineageDetailRunes {
		t.Errorf("detail length = %d runes, want truncated to %d", got, maxLineageDetailRunes)
	}
	if !strings.HasSuffix(fact.Detail, "…") {
		t.Error("truncated detail lacks an ellipsis")
	}
	if len(fact.Artifacts) != 2 {
		t.Fatalf("artifacts = %d, want 2: %+v", len(fact.Artifacts), fact.Artifacts)
	}
	wantPath := filepath.Join(runDir, "fetch.tsv")
	if fact.Artifacts[0].Path != wantPath || fact.Artifacts[0].Missing {
		t.Errorf("existing artifact = %+v, want %s not missing", fact.Artifacts[0], wantPath)
	}
	if !fact.Artifacts[1].Missing {
		t.Errorf("deleted artifact must be marked missing: %+v", fact.Artifacts[1])
	}
	if lineage[1].Kind != db.KindFinding || lineage[1].ID != findingID {
		t.Fatalf("second lineage parent = %+v, want finding %d", lineage[1], findingID)
	}

	// No derived_from parents → no block at all.
	bareID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "fresh direction"}, 5, "running", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	bare, _ := store.GetNode(bareID)
	if got := renderWorkerLaunchContext(ts, bare); got != "" {
		t.Fatalf("intent without lineage rendered %q", got)
	}
}

// Related runs: only other finished (done/blocked/exhausted) runs whose Facts
// share an intent asset, newest first, capped at 10, current intent excluded.
func TestWorkerLaunchContextRelatedRunsFilters(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := launchTestTask(t, d, "launch context related runs")
	store := d.Exploration(task.ExplorationID)
	workBase := t.TempDir()
	shared := launchTestRootAsset(t, d, "related-shared.example.test")
	other := launchTestRootAsset(t, d, "related-other.example.test")

	intentID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary":   "re-probe the shared host",
		"asset_ids": []int64{shared},
	}, 5, "running", "worker", []int64{shared})
	if err != nil {
		t.Fatal(err)
	}
	addRun := func(state string, assets []int64, withFact bool, artifact string) int64 {
		t.Helper()
		id, err := store.AddNode(db.KindIntent, map[string]any{"summary": "run " + state}, 5, state, "worker", assets)
		if err != nil {
			t.Fatal(err)
		}
		if !withFact {
			return id
		}
		payload := map[string]any{"summary": "conclusion of " + state}
		if artifact != "" {
			payload["artifacts"] = []factArtifact{{Path: artifact, What: "raw output"}}
		}
		factID, err := store.AddNode(db.KindFact, payload, 5, "confirmed", "worker", assets)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(id, db.RelYields, factID); err != nil {
			t.Fatal(err)
		}
		return id
	}
	doneID := addRun("done", []int64{shared}, true, "")
	blockedID := addRun("blocked", []int64{shared}, true, "")
	exhaustedID := addRun("exhausted", []int64{shared}, true, "")
	runningID := addRun("running", []int64{shared}, true, "")
	otherAssetID := addRun("done", []int64{other}, true, "")
	noFactID := addRun("done", []int64{shared}, false, "")

	intent, _ := store.GetNode(intentID)
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetWorkBase(workBase)
	out := renderWorkerLaunchContext(ts, intent)
	if out == "" {
		t.Fatal("expected a related-runs block")
	}
	content, _ := launchFrameContent(t, out, "related_intent_runs")
	// noFactID targets the shared asset itself (intent anchor), so it counts even
	// without Facts.
	for _, id := range []int64{doneID, blockedID, exhaustedID, noFactID} {
		if !strings.Contains(content, fmt.Sprintf("- intent %d ", id)) {
			t.Errorf("related run %d missing: %q", id, content)
		}
	}
	for _, id := range []int64{intentID, runningID, otherAssetID} {
		if strings.Contains(content, fmt.Sprintf("- intent %d ", id)) {
			t.Errorf("excluded run %d listed: %q", id, content)
		}
	}
	// newest first
	if strings.Index(content, fmt.Sprintf("- intent %d ", exhaustedID)) > strings.Index(content, fmt.Sprintf("- intent %d ", doneID)) {
		t.Errorf("runs not newest first: %q", content)
	}
}

func TestWorkerLaunchContextRelatedRunsCapArtifactsAndMissing(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := launchTestTask(t, d, "launch context related runs cap")
	store := d.Exploration(task.ExplorationID)
	workBase := t.TempDir()
	shared := launchTestRootAsset(t, d, "related-cap.example.test")

	intentID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary":   "current direction",
		"asset_ids": []int64{shared},
	}, 5, "running", "worker", []int64{shared})
	if err != nil {
		t.Fatal(err)
	}
	var oldest int64
	for i := 0; i < maxRelatedIntentRuns+2; i++ {
		run := "done"
		if i%2 == 1 {
			run = "blocked"
		}
		id, err := store.AddNode(db.KindIntent, map[string]any{"summary": fmt.Sprintf("earlier run %d", i)}, 5, run, "worker", []int64{shared})
		if err != nil {
			t.Fatal(err)
		}
		missingPath := fmt.Sprintf("i%d/gone-%d.tsv", id, i)
		factID, err := store.AddNode(db.KindFact, map[string]any{
			"summary":   "earlier conclusion",
			"artifacts": []factArtifact{{Path: missingPath, What: "captured output"}},
		}, 5, "confirmed", "worker", []int64{shared})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(id, db.RelYields, factID); err != nil {
			t.Fatal(err)
		}
		if oldest == 0 {
			oldest = id
		}
	}
	// One run with more artifacts than the per-run cap.
	bigID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "big run"}, 5, "done", "worker", []int64{shared})
	if err != nil {
		t.Fatal(err)
	}
	var arts []factArtifact
	bigDir := ensureRunDir(workBase, task.ID, bigID)
	for i := 0; i < maxRelatedRunArtifacts+3; i++ {
		name := fmt.Sprintf("f%d.tsv", i)
		if err := os.WriteFile(filepath.Join(bigDir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, factArtifact{Path: fmt.Sprintf("i%d/%s", bigID, name), What: "raw"})
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "big conclusion", "artifacts": arts}, 5, "confirmed", "worker", []int64{shared})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(bigID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}

	intent, _ := store.GetNode(intentID)
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetWorkBase(workBase)
	content, _ := launchFrameContent(t, renderWorkerLaunchContext(ts, intent), "related_intent_runs")

	if got := strings.Count(content, "- intent "); got != maxRelatedIntentRuns {
		t.Fatalf("related runs = %d, want cap %d:\n%s", got, maxRelatedIntentRuns, content)
	}
	if !strings.Contains(content, fmt.Sprintf("- intent %d ", bigID)) {
		t.Fatalf("newest run %d must be listed:\n%s", bigID, content)
	}
	if strings.Contains(content, fmt.Sprintf("- intent %d ", oldest)) {
		t.Fatalf("oldest run %d must fall outside the cap:\n%s", oldest, content)
	}
	if !strings.Contains(content, "(missing)") {
		t.Errorf("related-run artifacts must mark deleted files (missing):\n%s", content)
	}
	if !strings.Contains(content, "(+3 more)") {
		t.Errorf("artifact cap must be reported:\n%s", content)
	}
	if !strings.Contains(content, filepath.Join(workBase, "tasks", fmt.Sprint(task.ID), fmt.Sprintf("i%d", bigID))) {
		t.Errorf("missing run folder path in related block:\n%s", content)
	}
}

// Prompt changes: the old "Digressing is good" sentence is gone, the new launch
// guidance is present, and the worker + wrap-up prompts ask for Run Artifacts.
func TestWorkerPromptLaunchGuidance(t *testing.T) {
	out := renderWorkerGraphOverview(envelopeOverview(), newDataEnvelope())
	if strings.Contains(out, "Digressing is good") {
		t.Error("old digressing sentence still present")
	}
	for _, want := range []string{
		"Associate freely, but act only on your Intent; clues go into a Fact.",
		"Before any recon, check your lineage's Run Artifacts and the related Intent Runs listed in your system prompt — read their files instead of re-probing.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("overview missing %q", want)
		}
	}
	for name, prompt := range map[string]string{
		"workerDefaultTmpl":        workerDefaultTmpl,
		"settleWrapUpPrompt":       settleWrapUpPrompt,
		"workerTaskTimeoutDefault": workerTaskTimeoutDefault,
	} {
		if !strings.Contains(prompt, "artifacts") {
			t.Errorf("%s does not mention Run Artifacts in record_fact.artifacts", name)
		}
	}
}

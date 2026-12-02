package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

type artifactPathFixture struct {
	workBase string
	taskID   int64
	intentID int64
	runDir   string
	sibDir   string
	outside  string
}

func newArtifactPathFixture(t *testing.T) artifactPathFixture {
	t.Helper()
	base := t.TempDir()
	taskID := int64(42)
	intentID := int64(359)
	otherIntent := int64(360)

	taskDir := filepath.Join(base, "tasks", fmt.Sprint(taskID))
	runDir := filepath.Join(taskDir, fmt.Sprintf("i%d", intentID))
	sibDir := filepath.Join(taskDir, fmt.Sprintf("i%d", otherIntent))
	prefixDir := filepath.Join(taskDir, fmt.Sprintf("i%d_other", intentID))
	outside := t.TempDir()

	for _, dir := range []string{
		runDir,
		filepath.Join(runDir, "sub"),
		sibDir,
		prefixDir,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(runDir, "fetch_results.tsv"), "url\tstatus\n")
	write(filepath.Join(runDir, "sub", "endpoints.txt"), "/api/v1\n")
	write(filepath.Join(taskDir, "main.txt"), "main-task-file\n")
	write(filepath.Join(sibDir, "sibling.txt"), "sibling-secret\n")
	write(filepath.Join(prefixDir, "prefix.txt"), "prefix-secret\n")
	write(filepath.Join(outside, "secret.txt"), "outside-secret\n")

	// Symlinks inside runDir:
	// 1. internal symlink to valid file inside runDir
	if err := os.Symlink(filepath.Join(runDir, "fetch_results.tsv"), filepath.Join(runDir, "latest.tsv")); err != nil {
		t.Fatal(err)
	}
	// 2. escaping file symlink -> outside
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(runDir, "escape_file.txt")); err != nil {
		t.Fatal(err)
	}
	// 3. escaping directory symlink -> outside
	if err := os.Symlink(outside, filepath.Join(runDir, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	// 4. sibling-intent symlink -> ../i360/sibling.txt
	if err := os.Symlink(filepath.Join(sibDir, "sibling.txt"), filepath.Join(runDir, "escape_sibling.txt")); err != nil {
		t.Fatal(err)
	}
	// 5. broken symlink -> outside missing
	if err := os.Symlink(filepath.Join(outside, "nope.txt"), filepath.Join(runDir, "broken.txt")); err != nil {
		t.Fatal(err)
	}

	return artifactPathFixture{
		workBase: base,
		taskID:   taskID,
		intentID: intentID,
		runDir:   runDir,
		sibDir:   sibDir,
		outside:  outside,
	}
}

func TestResolveRunArtifactPathTable(t *testing.T) {
	f := newArtifactPathFixture(t)

	// Also create a symlinked intent dir i361 -> outside to verify runDir itself cannot be a symlink.
	symIntent := int64(361)
	if err := os.Symlink(f.outside, filepath.Join(f.workBase, "tasks", fmt.Sprint(f.taskID), fmt.Sprintf("i%d", symIntent))); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		workBase string
		taskID   int64
		intentID int64
		path     string
		want     string
		wantOK   bool
	}{
		{
			name:     "relative file in run dir",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "fetch_results.tsv",
			want:   "i359/fetch_results.tsv",
			wantOK: true,
		},
		{
			name:     "relative nested file",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "./sub/endpoints.txt",
			want:   "i359/sub/endpoints.txt",
			wantOK: true,
		},
		{
			name:     "absolute file inside run dir",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   filepath.Join(f.runDir, "sub", "endpoints.txt"),
			want:   "i359/sub/endpoints.txt",
			wantOK: true,
		},
		{
			name:     "internal symlink staying inside run dir",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "latest.tsv",
			want:   "i359/fetch_results.tsv",
			wantOK: true,
		},
		{
			name:     "empty path",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "   ",
			wantOK: false,
		},
		{
			name:     "missing file",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "does_not_exist.txt",
			wantOK: false,
		},
		{
			name:     "dot directory",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   ".",
			wantOK: false,
		},
		{
			name:     "subdirectory not a regular file",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "sub",
			wantOK: false,
		},
		{
			name:     "dotdot escape to outside",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "../../../secret.txt",
			wantOK: false,
		},
		{
			name:     "dotdot escape to sibling intent",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "../i360/sibling.txt",
			wantOK: false,
		},
		{
			name:     "dotdot segment even resolving back inside",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "sub/../fetch_results.tsv",
			wantOK: false,
		},
		{
			name:     "absolute path outside workBase",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   filepath.Join(f.outside, "secret.txt"),
			wantOK: false,
		},
		{
			name:     "absolute path in parent task dir",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   filepath.Join(f.workBase, "tasks", fmt.Sprint(f.taskID), "main.txt"),
			wantOK: false,
		},
		{
			name:     "absolute path in sibling intent dir",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   filepath.Join(f.sibDir, "sibling.txt"),
			wantOK: false,
		},
		{
			name:     "prefix collision sibling directory",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   filepath.Join(f.workBase, "tasks", fmt.Sprint(f.taskID), "i359_other", "prefix.txt"),
			wantOK: false,
		},
		{
			name:     "symlink file escaping run dir",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "escape_file.txt",
			wantOK: false,
		},
		{
			name:     "symlink dir escaping run dir",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "escape_dir/secret.txt",
			wantOK: false,
		},
		{
			name:     "symlink escaping to sibling intent dir",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "escape_sibling.txt",
			wantOK: false,
		},
		{
			name:     "broken symlink",
			workBase: f.workBase, taskID: f.taskID, intentID: f.intentID,
			path:   "broken.txt",
			wantOK: false,
		},
		{
			name:     "symlinked run dir itself",
			workBase: f.workBase, taskID: f.taskID, intentID: symIntent,
			path:   "secret.txt",
			wantOK: false,
		},
		{
			name:     "missing workBase",
			workBase: "", taskID: f.taskID, intentID: f.intentID,
			path:   "fetch_results.tsv",
			wantOK: false,
		},
		{
			name:     "missing taskID",
			workBase: f.workBase, taskID: 0, intentID: f.intentID,
			path:   "fetch_results.tsv",
			wantOK: false,
		},
		{
			name:     "missing intentID",
			workBase: f.workBase, taskID: f.taskID, intentID: 0,
			path:   "fetch_results.tsv",
			wantOK: false,
		},
	}

	// A relative workBase (the server may be started from any cwd) must still
	// accept an absolute path inside the run dir.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relBase, err := filepath.Rel(cwd, f.workBase)
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, struct {
		name     string
		workBase string
		taskID   int64
		intentID int64
		path     string
		want     string
		wantOK   bool
	}{
		name:     "relative workBase with absolute path",
		workBase: relBase, taskID: f.taskID, intentID: f.intentID,
		path:   filepath.Join(f.runDir, "fetch_results.tsv"),
		want:   "i359/fetch_results.tsv",
		wantOK: true,
	})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveRunArtifactPath(tc.workBase, tc.taskID, tc.intentID, tc.path)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("resolveRunArtifactPath(%q) unexpected err: %v", tc.path, err)
				}
				if got != tc.want {
					t.Fatalf("resolveRunArtifactPath(%q) = %q, want %q", tc.path, got, tc.want)
				}
			} else if err == nil {
				t.Fatalf("resolveRunArtifactPath(%q) = %q, want error", tc.path, got)
			}
		})
	}
}

func TestNormalizeArtifactWhat(t *testing.T) {
	got := normalizeArtifactWhat("  \x00hello\nworld\tfrom\x7f\x07run  ")
	if got != "hello world fromrun" {
		t.Fatalf("normalizeArtifactWhat = %q, want %q", got, "hello world fromrun")
	}
	for _, r := range got {
		if unicode.IsControl(r) {
			t.Fatalf("control rune %U survived in %q", r, got)
		}
	}

	long := strings.Repeat("é", 250)
	capped := normalizeArtifactWhat(long)
	if n := utf8.RuneCountInString(capped); n > maxFactArtifactWhatRunes {
		t.Fatalf("rune count = %d, want <= %d", n, maxFactArtifactWhatRunes)
	}
}

func TestRecordFactDescriptionAndSchemaIncludeArtifacts(t *testing.T) {
	tool := NewToolSet(nil, "worker").recordFact()
	desc := tool.Description()
	for _, want := range []string{
		"raw tool output",
		"captured responses/downloads",
		"derived data",
		"reusable scripts/wordlists",
		"save_task_credential",
	} {
		if !strings.Contains(desc, want) {
			t.Errorf("record_fact description missing %q", want)
		}
	}

	schema := tool.InputSchema()
	props, _ := schema["properties"].(map[string]any)
	artProp, ok := props["artifacts"].(map[string]any)
	if !ok {
		t.Fatalf("record_fact schema missing artifacts property: %#v", props)
	}
	if artProp["type"] != "array" {
		t.Fatalf("artifacts type = %v, want array", artProp["type"])
	}
	factsProp, _ := props["facts"].(map[string]any)
	if fdesc, _ := factsProp["description"].(string); !strings.Contains(fdesc, "artifacts") {
		t.Errorf("facts description should mention artifacts: %q", fdesc)
	}
}

func TestRecordFactArtifactsSingleAndWarnings(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("fact artifacts single", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "probe target"}, 5, "running", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	otherIntentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "other intent"}, 5, "running", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	workBase := t.TempDir()
	runDir := ensureRunDir(workBase, task.ID, intentID)
	otherRunDir := ensureRunDir(workBase, task.ID, otherIntentID)
	outside := t.TempDir()

	if err := os.MkdirAll(filepath.Join(runDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "raw.txt"), []byte("RAW-FILE-CONTENT-NEVER-COPY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "sub", "parsed.tsv"), []byte("a\tb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherRunDir, "other.txt"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(runDir, "link_out.txt")); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetOwnerNode(intentID)
	ts.SetWorkBase(workBase)
	tool := ts.recordFact()

	// 1. Valid relative + valid absolute + invalid entries -> valid ones kept, invalid ones dropped with warning, Fact stored.
	in, _ := json.Marshal(map[string]any{
		"summary":   "probed endpoints",
		"intent_id": intentID,
		"artifacts": []map[string]string{
			{"path": "raw.txt", "what": "  raw\nresponse\x00 "},
			{"path": filepath.Join(runDir, "sub", "parsed.tsv"), "what": "parsed endpoint table"},
			{"path": "missing.txt", "what": "does not exist"},
			{"path": "../i" + fmt.Sprint(otherIntentID) + "/other.txt", "what": "traversal"},
			{"path": filepath.Join(outside, "secret.txt"), "what": "outside"},
			{"path": "link_out.txt", "what": "symlink escape"},
		},
	})
	res := callToolText(t, tool, string(in))
	if res.IsError {
		t.Fatalf("record_fact should not reject fact when artifacts are invalid: %s", res.Flatten())
	}
	txt := res.Flatten()
	if !strings.HasPrefix(txt, "fact recorded: ") || !strings.Contains(txt, "missing.txt") || !strings.Contains(txt, "link_out.txt") {
		t.Fatalf("unexpected tool result text: %q", txt)
	}

	factID := nodeIDByPayload(t, store, db.KindFact, "summary", "probed endpoints")
	node, err := store.GetNode(factID)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): %v", factID, err)
	}
	if strings.Contains(string(node.Payload), "RAW-FILE-CONTENT-NEVER-COPY") {
		t.Fatal("file content was copied into fact payload")
	}
	var payload struct {
		Artifacts []factArtifact `json:"artifacts"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Artifacts) != 2 {
		t.Fatalf("stored artifacts = %+v, want 2", payload.Artifacts)
	}
	wantPrefix := fmt.Sprintf("i%d/", intentID)
	if payload.Artifacts[0].Path != wantPrefix+"raw.txt" || payload.Artifacts[0].What != "raw response" {
		t.Fatalf("artifact[0] = %+v", payload.Artifacts[0])
	}
	if payload.Artifacts[1].Path != wantPrefix+"sub/parsed.tsv" || payload.Artifacts[1].What != "parsed endpoint table" {
		t.Fatalf("artifact[1] = %+v", payload.Artifacts[1])
	}

	// 2. Cap at 20 artifacts enforced: 25 valid files -> 20 stored, warning emitted.
	var many []map[string]string
	for i := range 25 {
		name := fmt.Sprintf("item-%02d.txt", i)
		if err := os.WriteFile(filepath.Join(runDir, name), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		many = append(many, map[string]string{"path": name, "what": fmt.Sprintf("file %d", i)})
	}
	inCap, _ := json.Marshal(map[string]any{
		"summary":   "many artifacts",
		"intent_id": intentID,
		"artifacts": many,
	})
	resCap := callToolText(t, tool, string(inCap))
	if resCap.IsError || !strings.Contains(strings.ToLower(resCap.Flatten()), "cap") && !strings.Contains(resCap.Flatten(), "20") {
		t.Fatalf("expected cap warning on 25 artifacts, got IsError=%v text=%q", resCap.IsError, resCap.Flatten())
	}
	capFactID := nodeIDByPayload(t, store, db.KindFact, "summary", "many artifacts")
	capNode, _ := store.GetNode(capFactID)
	var capPayload struct {
		Artifacts []factArtifact `json:"artifacts"`
	}
	_ = json.Unmarshal(capNode.Payload, &capPayload)
	if len(capPayload.Artifacts) != maxFactArtifacts {
		t.Fatalf("cap stored %d artifacts, want %d", len(capPayload.Artifacts), maxFactArtifacts)
	}

	// 3. Passing another intent_id than the current ownerNode drops artifacts with warning, still records the Fact.
	inWrongIntent, _ := json.Marshal(map[string]any{
		"summary":   "cross-intent fact",
		"intent_id": otherIntentID,
		"artifacts": []map[string]string{
			{"path": "other.txt", "what": "belongs to another intent"},
		},
	})
	resWrong := callToolText(t, tool, string(inWrongIntent))
	if resWrong.IsError || !strings.Contains(resWrong.Flatten(), "other.txt") {
		t.Fatalf("expected warning dropping other intent artifact, got IsError=%v text=%q", resWrong.IsError, resWrong.Flatten())
	}
	wrongID := nodeIDByPayload(t, store, db.KindFact, "summary", "cross-intent fact")
	wrongNode, _ := store.GetNode(wrongID)
	var wrongPayload map[string]any
	_ = json.Unmarshal(wrongNode.Payload, &wrongPayload)
	if _, has := wrongPayload["artifacts"]; has {
		t.Fatalf("expected no artifacts stored for mismatched intent, got %#v", wrongPayload["artifacts"])
	}

	// 4. Omitting intent_id when ownerNode is set still resolves artifacts in ownerNode's run dir.
	inOmittedIntent, _ := json.Marshal(map[string]any{
		"summary":   "omitted intent_id fact",
		"artifacts": []map[string]string{{"path": "raw.txt", "what": "owner run artifact"}},
	})
	resOmitted := callToolText(t, tool, string(inOmittedIntent))
	if resOmitted.IsError || strings.Contains(resOmitted.Flatten(), "warning:") {
		t.Fatalf("expected clean record when ownerNode is set, got IsError=%v text=%q", resOmitted.IsError, resOmitted.Flatten())
	}
	omittedID := nodeIDByPayload(t, store, db.KindFact, "summary", "omitted intent_id fact")
	omittedNode, _ := store.GetNode(omittedID)
	var omittedPayload struct {
		Artifacts []factArtifact `json:"artifacts"`
	}
	_ = json.Unmarshal(omittedNode.Payload, &omittedPayload)
	if len(omittedPayload.Artifacts) != 1 || omittedPayload.Artifacts[0].Path != wantPrefix+"raw.txt" {
		t.Fatalf("omitted intent_id artifacts = %+v", omittedPayload.Artifacts)
	}

	// 5. Unset ownerNode (e.g. mainagent) drops artifacts with warning, still stores the Fact.
	noOwnerTS := NewToolSet(store, "human")
	noOwnerTS.SetTaskID(task.ID)
	noOwnerTS.SetWorkBase(workBase)
	inNoOwner, _ := json.Marshal(map[string]any{
		"summary":   "no owner fact",
		"intent_id": intentID,
		"artifacts": []map[string]string{{"path": "raw.txt", "what": "cannot claim worker dir"}},
	})
	resNoOwner := callToolText(t, noOwnerTS.recordFact(), string(inNoOwner))
	if resNoOwner.IsError || !strings.Contains(resNoOwner.Flatten(), "raw.txt") {
		t.Fatalf("expected warning when ownerNode unset, got IsError=%v text=%q", resNoOwner.IsError, resNoOwner.Flatten())
	}
	noOwnerID := nodeIDByPayload(t, store, db.KindFact, "summary", "no owner fact")
	noOwnerNode, _ := store.GetNode(noOwnerID)
	var noOwnerPayload map[string]any
	_ = json.Unmarshal(noOwnerNode.Payload, &noOwnerPayload)
	if _, has := noOwnerPayload["artifacts"]; has {
		t.Fatalf("expected no artifacts stored when ownerNode unset, got %#v", noOwnerPayload["artifacts"])
	}
}

func TestRecordFactArtifactsBatch(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("fact artifacts batch", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "batch intent"}, 5, "running", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	workBase := t.TempDir()
	runDir := ensureRunDir(workBase, task.ID, intentID)
	if err := os.WriteFile(filepath.Join(runDir, "one.txt"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetOwnerNode(intentID)
	ts.SetWorkBase(workBase)

	in, _ := json.Marshal(map[string]any{
		"intent_id": intentID,
		"facts": []map[string]any{
			{
				"summary": "batch valid artifact",
				"artifacts": []map[string]string{
					{"path": "one.txt", "what": "first file"},
				},
			},
			{
				"summary": "batch invalid artifact only",
				"artifacts": []map[string]string{
					{"path": "../escape.txt", "what": "bad"},
				},
			},
		},
	})
	res := callToolText(t, ts.recordFact(), string(in))
	if res.IsError {
		t.Fatalf("batch record_fact error: %s", res.Flatten())
	}
	var out struct {
		IDs      []int64           `json:"ids"`
		Errors   map[string]string `json:"errors"`
		Warnings []string          `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal batch output %q: %v", res.Flatten(), err)
	}
	if len(out.IDs) != 2 || out.IDs[0] <= 0 || out.IDs[1] <= 0 {
		t.Fatalf("both facts should be recorded: ids=%v errors=%v", out.IDs, out.Errors)
	}
	if len(out.Warnings) == 0 || !strings.Contains(strings.Join(out.Warnings, "\n"), "../escape.txt") {
		t.Fatalf("expected warning for dropped batch artifact, got %v", out.Warnings)
	}

	n0, _ := store.GetNode(out.IDs[0])
	var p0 struct {
		Artifacts []factArtifact `json:"artifacts"`
	}
	_ = json.Unmarshal(n0.Payload, &p0)
	if len(p0.Artifacts) != 1 || p0.Artifacts[0].Path != fmt.Sprintf("i%d/one.txt", intentID) {
		t.Fatalf("fact 0 artifacts = %+v", p0.Artifacts)
	}

	n1, _ := store.GetNode(out.IDs[1])
	var p1 map[string]any
	_ = json.Unmarshal(n1.Payload, &p1)
	if _, has := p1["artifacts"]; has {
		t.Fatalf("fact 1 should have no artifacts, got %#v", p1["artifacts"])
	}
}

func TestNodeDetailFactArtifacts(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	sourceTask, err := d.CreateTaskWithOptions("source task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(sourceTask.ID) })
	curTask, err := d.CreateTaskWithOptions("current task", "goal", db.TaskCreateOptions{SourceTaskIDs: []int64{sourceTask.ID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(curTask.ID) })

	workBase := t.TempDir()

	// Current task fact with one existing artifact and one later-deleted artifact.
	curStore := d.Exploration(curTask.ExplorationID)
	curIntent, err := curStore.AddNode(db.KindIntent, map[string]any{"summary": "cur intent"}, 5, "running", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	curRunDir := ensureRunDir(workBase, curTask.ID, curIntent)
	keepPath := filepath.Join(curRunDir, "keep.tsv")
	gonePath := filepath.Join(curRunDir, "gone.tsv")
	if err := os.WriteFile(keepPath, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gonePath, []byte("temp"), 0o600); err != nil {
		t.Fatal(err)
	}

	workerTS := NewToolSet(curStore, "worker")
	workerTS.SetTaskID(curTask.ID)
	workerTS.SetOwnerNode(curIntent)
	workerTS.SetWorkBase(workBase)
	in, _ := json.Marshal(map[string]any{
		"summary":   "cur fact with artifacts",
		"intent_id": curIntent,
		"artifacts": []map[string]string{
			{"path": "keep.tsv", "what": "still on disk"},
			{"path": "gone.tsv", "what": "deleted later"},
		},
	})
	if res := callToolText(t, workerTS.recordFact(), string(in)); res.IsError {
		t.Fatalf("record_fact: %s", res.Flatten())
	}
	if err := os.Remove(gonePath); err != nil {
		t.Fatal(err)
	}

	curFactID := nodeIDByPayload(t, curStore, db.KindFact, "summary", "cur fact with artifacts")

	// Planner reading node_detail on current task fact.
	plannerTS := NewToolSet(curStore, "planner")
	plannerTS.SetTaskID(curTask.ID)
	plannerTS.SetWorkBase(workBase)
	detailRes, err := plannerTS.nodeDetail().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, curFactID)), nil)
	if err != nil || detailRes.IsError {
		t.Fatalf("node_detail error: err=%v res=%s", err, detailRes.Flatten())
	}
	var detail struct {
		Payload struct {
			Artifacts []struct {
				Path    string `json:"path"`
				What    string `json:"what"`
				Missing bool   `json:"missing"`
				Status  string `json:"status"`
			} `json:"artifacts"`
		} `json:"payload"`
	}
	if err := json.Unmarshal([]byte(detailRes.Flatten()), &detail); err != nil {
		t.Fatalf("unmarshal node_detail: %v (%s)", err, detailRes.Flatten())
	}
	if len(detail.Payload.Artifacts) != 2 {
		t.Fatalf("artifacts len = %d, want 2 (%s)", len(detail.Payload.Artifacts), detailRes.Flatten())
	}
	a0, a1 := detail.Payload.Artifacts[0], detail.Payload.Artifacts[1]
	if a0.Path != keepPath || a0.Missing || a0.Status != "" {
		t.Fatalf("existing artifact rendered = %+v, want path=%s non-missing", a0, keepPath)
	}
	if a1.Path != gonePath || !a1.Missing || a1.Status != "(missing)" {
		t.Fatalf("missing artifact rendered = %+v, want path=%s missing=true status=(missing)", a1, gonePath)
	}

	// Inherited fact from source task: node_detail resolves against sourceTask.ID.
	srcStore := d.Exploration(sourceTask.ExplorationID)
	srcIntent, err := srcStore.AddNode(db.KindIntent, map[string]any{"summary": "src intent"}, 5, "done", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	srcRunDir := ensureRunDir(workBase, sourceTask.ID, srcIntent)
	srcFile := filepath.Join(srcRunDir, "src.log")
	if err := os.WriteFile(srcFile, []byte("src"), 0o600); err != nil {
		t.Fatal(err)
	}
	srcFactID, err := srcStore.AddNode(db.KindFact, map[string]any{
		"summary": "inherited fact",
		"artifacts": []map[string]string{
			{"path": fmt.Sprintf("i%d/src.log", srcIntent), "what": "source log"},
		},
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	inhRes, err := plannerTS.nodeDetail().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, srcFactID)), nil)
	if err != nil || inhRes.IsError {
		t.Fatalf("inherited node_detail error: err=%v res=%s", err, inhRes.Flatten())
	}
	var inhDetail struct {
		Payload struct {
			Artifacts []struct {
				Path    string `json:"path"`
				Missing bool   `json:"missing"`
			} `json:"artifacts"`
		} `json:"payload"`
	}
	if err := json.Unmarshal([]byte(inhRes.Flatten()), &inhDetail); err != nil {
		t.Fatal(err)
	}
	if len(inhDetail.Payload.Artifacts) != 1 || inhDetail.Payload.Artifacts[0].Path != srcFile || inhDetail.Payload.Artifacts[0].Missing {
		t.Fatalf("inherited artifact rendered = %+v, want %s", inhDetail.Payload.Artifacts, srcFile)
	}
}

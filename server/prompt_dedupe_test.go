package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func newPromptDedupeTestAgent(t *testing.T, pg *db.DB) (*db.Agent, string) {
	t.Helper()
	key := fmt.Sprintf("dedupe_test_%d", time.Now().UnixNano())
	a, err := pg.CreateAgent(key, "Prompt Dedupe Test", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteAgent(key) })
	return a, key
}

func openPromptDedupeDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

// TestPromptDedupeUpgradesUntouchedDefault: a stored prompt that still equals the
// previous built-in default is replaced by a new version carrying the deduped text.
func TestPromptDedupeUpgradesUntouchedDefault(t *testing.T) {
	pg := openPromptDedupeDB(t)
	a, key := newPromptDedupeTestAgent(t, pg)

	oldBody := "previous default body that still has duplicates"
	newBody := "deduped default body"
	if err := pg.SeedPromptIfEmpty(a.ID, oldBody); err != nil {
		t.Fatal(err)
	}
	up := agent.PromptUpgrade{
		AgentKey:       key,
		PreviousSHA256: agent.PromptSHA256(oldBody),
		Template:       newBody,
		Note:           "dedupe v1 test",
	}

	res, err := applyPromptUpgrade(pg, up)
	if err != nil {
		t.Fatal(err)
	}
	if res != promptUpgraded {
		t.Fatalf("result=%s, want %s", res, promptUpgraded)
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil || cur != newBody {
		t.Fatalf("current prompt=%q err=%v, want the deduped body", cur, err)
	}
	vers, err := pg.ListPromptVersions(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(vers) != 2 {
		t.Fatalf("versions=%d, want 2 (old kept + new appended)", len(vers))
	}
	if vers[0].Template != newBody || !strings.Contains(vers[0].Note, "dedupe v1") {
		t.Fatalf("newest version=%+v, want deduped body + note", vers[0])
	}
	if vers[1].Template != oldBody {
		t.Fatalf("previous version=%q, want the old default preserved", vers[1].Template)
	}
}

// TestPromptDedupeSkipsCustomized: any stored prompt that is not byte-identical to
// the previous default is user content and must never be overwritten.
func TestPromptDedupeSkipsCustomized(t *testing.T) {
	pg := openPromptDedupeDB(t)
	a, key := newPromptDedupeTestAgent(t, pg)

	custom := "my custom prompt with local edits"
	if err := pg.SeedPromptIfEmpty(a.ID, custom); err != nil {
		t.Fatal(err)
	}
	up := agent.PromptUpgrade{
		AgentKey:       key,
		PreviousSHA256: agent.PromptSHA256("previous default body"),
		Template:       "deduped default body",
		Note:           "dedupe v1 test",
	}

	res, err := applyPromptUpgrade(pg, up)
	if err != nil {
		t.Fatal(err)
	}
	if res != promptCustomized {
		t.Fatalf("result=%s, want %s", res, promptCustomized)
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil || cur != custom {
		t.Fatalf("custom prompt was touched: current=%q err=%v", cur, err)
	}
	vers, _ := pg.ListPromptVersions(a.ID)
	if len(vers) != 1 {
		t.Fatalf("versions=%d, want 1 (no new version for customized prompts)", len(vers))
	}
}

// TestPromptDedupeSecondRunNoOp: rerunning the same upgrade after it applied (or on
// a fresh DB that already seeded the new default) appends nothing.
func TestPromptDedupeSecondRunNoOp(t *testing.T) {
	pg := openPromptDedupeDB(t)
	a, key := newPromptDedupeTestAgent(t, pg)

	oldBody := "previous default body"
	newBody := "deduped default body"
	if err := pg.SeedPromptIfEmpty(a.ID, oldBody); err != nil {
		t.Fatal(err)
	}
	up := agent.PromptUpgrade{
		AgentKey:       key,
		PreviousSHA256: agent.PromptSHA256(oldBody),
		Template:       newBody,
		Note:           "dedupe v1 test",
	}
	if res, err := applyPromptUpgrade(pg, up); err != nil || res != promptUpgraded {
		t.Fatalf("first run: result=%s err=%v", res, err)
	}

	res, err := applyPromptUpgrade(pg, up)
	if err != nil {
		t.Fatal(err)
	}
	if res != promptAlreadyCurrent {
		t.Fatalf("second run result=%s, want %s", res, promptAlreadyCurrent)
	}
	vers, _ := pg.ListPromptVersions(a.ID)
	if len(vers) != 2 {
		t.Fatalf("versions=%d after second run, want 2 (no duplicate version)", len(vers))
	}
	cur, _ := pg.CurrentPrompt(a.ID)
	if cur != newBody {
		t.Fatalf("current=%q, want %q", cur, newBody)
	}
}

// TestPromptDedupeFlagGuard: once the one-time flag is set, startup touches nothing.
func TestPromptDedupeFlagGuard(t *testing.T) {
	pg := openPromptDedupeDB(t)
	s := &Server{m: &Manager{pg: pg}}

	worker, err := pg.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Skipf("worker agent not seeded in this test DB (%v)", err)
	}
	before, err := pg.CurrentPrompt(worker.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(promptDedupeFlag, "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, promptDedupeFlag) })

	s.seedPromptDedupeV1()

	after, err := pg.CurrentPrompt(worker.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("flag-guarded migration changed the worker prompt")
	}
}

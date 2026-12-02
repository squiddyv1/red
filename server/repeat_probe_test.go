package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// fakeRepeatProbeStore returns every seeded row, deliberately ignoring the
// excludeIntentID argument, so the gate's own-intent filter is exercised too.
// The real store query already excludes the current intent (covered by
// TestBashToolUsesExcludingAndResultLookup).
type fakeRepeatProbeStore struct {
	uses      []db.Activity
	results   map[string]*db.Activity
	summaries map[int64]string
	facts     map[int64][]int64
	artifacts map[int64][]repeatProbeArtifact
}

func (f *fakeRepeatProbeStore) BashToolUsesExcluding(int64, int) ([]db.Activity, error) {
	return f.uses, nil
}

func (f *fakeRepeatProbeStore) ToolResultByToolUseID(id string) (*db.Activity, error) {
	return f.results[id], nil
}

func (f *fakeRepeatProbeStore) IntentSummary(id int64) (string, error) {
	return f.summaries[id], nil
}

func (f *fakeRepeatProbeStore) IntentFactsAndArtifacts(id int64) ([]int64, []repeatProbeArtifact, error) {
	return f.facts[id], f.artifacts[id], nil
}

func int64p(v int64) *int64 { return &v }

func bashUse(node, activityID int64, toolUseID, command string) db.Activity {
	return db.Activity{
		ID: activityID, NodeID: int64p(node), Worker: "w", Kind: "tool_use",
		Tool: "Bash", ToolUseID: toolUseID, Detail: `{"command":` + jsonQuote(command) + `}`,
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func repeatProbeContext(intentID int64) context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1, ExplorationID: 2, IntentID: intentID})
}

func bashInput(command string) []byte {
	return []byte(`{"command":` + jsonQuote(command) + `}`)
}

func TestRepeatProbeGateBlocksAndOverrides(t *testing.T) {
	const (
		earlierIntent   = int64(2)
		currentIntent   = int64(7)
		earlierActivity = int64(42)
	)
	store := &fakeRepeatProbeStore{
		uses: []db.Activity{
			bashUse(earlierIntent, 41, "tu-earlier", "curl -sS -D a.txt https://x/"),
			bashUse(currentIntent, 40, "tu-own", "nmap -p80 own.example"),
		},
		results: map[string]*db.Activity{
			"tu-earlier": {ID: earlierActivity, Kind: "tool_result", Detail: "HTTP/1.1 200 OK\n<title>ESG portal</title>"},
			"tu-own":     {ID: 40, Kind: "tool_result", Detail: "80/tcp open http"},
		},
		summaries: map[int64]string{earlierIntent: "Map the ESG portal login surface"},
		facts:     map[int64][]int64{earlierIntent: {11, 12}},
		artifacts: map[int64][]repeatProbeArtifact{earlierIntent: {{Path: "i2/fetch.tsv", What: "fetched URLs"}}},
	}
	var events []db.Activity
	gate := newRepeatProbeGate(store, func(a db.Activity) { events = append(events, a) })
	ctx := repeatProbeContext(currentIntent)

	// A different output file, extra silence flags and a timeout wrapper are the
	// same probe as the earlier intent's command.
	block, msg := gate.check(ctx, "Bash", bashInput("timeout 20 curl -s -D b.txt --max-time 5 https://x/"))
	if !block {
		t.Fatal("expected the first attempt at another intent's probe to be blocked")
	}
	for _, want := range []string{
		"#2", "Map the ESG portal login surface", "curl -sS -D a.txt https://x/",
		"id: 42", "HTTP/1.1 200 OK", "field=repeat_probe_output",
		"#11", "#12", "i2/fetch.tsv", "fetched URLs",
		"re-issue the identical command",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("block message missing %q:\n%s", want, msg)
		}
	}
	if len(events) != 1 {
		t.Fatalf("blocked probe emitted %d events, want 1", len(events))
	}
	assertRepeatProbeEvent(t, events[0], "blocked", earlierIntent, earlierActivity)

	// The identical re-issue passes and is recorded as an override.
	block, _ = gate.check(ctx, "Bash", bashInput("timeout 20 curl -s -D b.txt --max-time 5 https://x/"))
	if block {
		t.Fatal("identical re-issue should pass after the first block")
	}
	if len(events) != 2 {
		t.Fatalf("override emitted %d events total, want 2", len(events))
	}
	assertRepeatProbeEvent(t, events[1], "overridden", earlierIntent, earlierActivity)

	// The worker's own earlier probe is never a Repeat Probe.
	if block, _ := gate.check(ctx, "Bash", bashInput("nmap -p80 own.example")); block {
		t.Fatal("own earlier command must not be blocked")
	}
}

func assertRepeatProbeEvent(t *testing.T, ev db.Activity, outcome string, intentID, activityID int64) {
	t.Helper()
	if ev.Kind != "repeat_probe" {
		t.Fatalf("event kind = %q, want repeat_probe", ev.Kind)
	}
	var meta repeatProbeMetadata
	if err := json.Unmarshal(ev.Metadata, &meta); err != nil {
		t.Fatalf("event metadata is not JSON: %v (%s)", err, ev.Metadata)
	}
	if meta.Outcome != outcome || meta.EarlierIntentID != intentID || meta.EarlierActivityID != activityID || meta.ProbeKey == "" {
		t.Fatalf("event metadata = %+v, want outcome=%s intent=%d activity=%d with a probe key", meta, outcome, intentID, activityID)
	}
}

func TestRepeatProbeGatePassesUntouchedInputs(t *testing.T) {
	store := &fakeRepeatProbeStore{
		uses: []db.Activity{
			bashUse(2, 41, "tu-earlier", "curl -sS -D a.txt https://x/"),
			bashUse(2, 43, "tu-post", `curl -s -X POST https://x/login`),
		},
		results: map[string]*db.Activity{
			"tu-earlier": {ID: 42, Kind: "tool_result", Detail: "HTTP/1.1 200 OK"},
			"tu-post":    {ID: 44, Kind: "tool_result", Detail: "created"},
		},
	}
	gate := newRepeatProbeGate(store, nil)

	cases := []struct {
		name string
		tool string
		cmd  string
	}{
		{name: "planner or main agent has no intent", tool: "Bash", cmd: "curl https://x/"},
		{name: "non-Bash tool", tool: "Read", cmd: "curl https://x/"},
		{name: "non-recon command", tool: "Bash", cmd: "ls -la"},
		{name: "POST is not keyed", tool: "Bash", cmd: "curl -s -X POST https://x/"},
		{name: "loop variable target is not keyable", tool: "Bash", cmd: `for p in a b; do curl -s https://x/$p; done`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := repeatProbeContext(7)
			if tc.name == "planner or main agent has no intent" {
				ctx = agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1, ExplorationID: 2})
			}
			if block, msg := gate.check(ctx, tc.tool, bashInput(tc.cmd)); block {
				t.Fatalf("check(%q) blocked: %s", tc.cmd, msg)
			}
		})
	}
}

func TestRepeatProbeGateIgnoresFailedEarlierProbe(t *testing.T) {
	store := &fakeRepeatProbeStore{
		uses: []db.Activity{bashUse(2, 41, "tu-blocked", "curl https://x/")},
		results: map[string]*db.Activity{
			"tu-blocked": {ID: 42, Kind: "tool_result", IsError: true, Detail: "Blocked by hook: [Planner steering] stop"},
		},
	}
	gate := newRepeatProbeGate(store, nil)
	if block, msg := gate.check(repeatProbeContext(7), "Bash", bashInput("curl https://x/")); block {
		t.Fatalf("a hook-blocked earlier attempt is not evidence and must not block: %s", msg)
	}
}

func TestRepeatProbeGateKeyDifference(t *testing.T) {
	store := &fakeRepeatProbeStore{
		uses:    []db.Activity{bashUse(2, 41, "tu-nmap", "nmap -p- h")},
		results: map[string]*db.Activity{"tu-nmap": {ID: 42, Kind: "tool_result", Detail: "22/tcp open ssh"}},
	}
	gate := newRepeatProbeGate(store, nil)
	if block, msg := gate.check(repeatProbeContext(7), "Bash", bashInput("nmap -p80 h")); block {
		t.Fatalf("nmap -p80 must not match the earlier -p- scan: %s", msg)
	}
}

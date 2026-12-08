package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// echoTestIntent is an intent with a goal, a ToolSet that runs it, and helpers
// to record tool calls and facts on it.
type echoTestIntent struct {
	t      *testing.T
	s      *db.ExplorationStore
	tsx    *ToolSet
	intent int64
	n      int
}

func newEchoTestIntent(t *testing.T) *echoTestIntent {
	s := guardTaskStore(t)
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"text": "explain HTTP caching headers"}, "running")
	tsx := NewToolSet(s, "worker-5")
	tsx.SetOwnerNode(intent)
	return &echoTestIntent{t: t, s: s, tsx: tsx, intent: intent}
}

// call records a tool_use with input and its tool_result with output, and
// returns the tool_result activity id.
func (e *echoTestIntent) call(tool string, input map[string]string, output string) int64 {
	e.t.Helper()
	e.n++
	useID := "toolu_echo_" + strconv.Itoa(e.n)
	in, _ := json.Marshal(input)
	if _, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "tool_use", Tool: tool, ToolUseID: useID, Summary: tool, Detail: string(in)}); err != nil {
		e.t.Fatal(err)
	}
	id, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "tool_result", Tool: tool, ToolUseID: useID, Detail: output})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// fact records an observed fact quoting evidence and returns its payload, then
// tries to prove a fresh goal with it.
func (e *echoTestIntent) fact(evidence string) (payload map[string]any, proved bool, refusal string) {
	e.t.Helper()
	in, _ := json.Marshal(map[string]string{"summary": "caching headers explained", "evidence": evidence, "confidence": "observed"})
	out := callGuardTool(e.t, e.tsx.recordFact(), string(in)).Flatten()
	if !strings.HasPrefix(out, "fact recorded: ") {
		e.t.Fatalf("record_fact: %q", out)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(out, "fact recorded: "), 10, 64)
	if err != nil {
		e.t.Fatal(err)
	}
	n, err := e.s.GetNode(id)
	if err != nil || n == nil {
		e.t.Fatalf("node %d: %v", id, err)
	}
	_ = json.Unmarshal(n.Payload, &payload)
	goal := addGuardNode(e.t, e.s, db.KindGoal, map[string]any{"text": "explain caching"}, "open")
	res := callGuardTool(e.t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(id, 10)+`,"reason":"x"}`)
	return payload, !res.IsError && nodeState(e.t, e.s, goal) == "met", res.Flatten()
}

// A tool result that only repeats what the agent wrote into a tool's input,
// in the same call or in an earlier one, is not an observation: the fact is
// stored unverified and cannot prove a goal.
func TestFactProvenanceRefusesEchoedToolInput(t *testing.T) {
	const heredoc = "Cache-Control tells clients how long they may reuse a response."
	const printf = `The "Vary" header <names> the request headers a cache must match.`
	const written = "ETag lets a client revalidate a cached copy cheaply."
	const mixed = "Expires is the older, absolute form of a freshness lifetime."
	cases := []struct {
		name     string
		calls    func(e *echoTestIntent)
		evidence string
	}{
		{"heredoc then cat in one call", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": "cat > notes.txt <<'EOF'\n" + heredoc + "\nEOF\ncat notes.txt"}, heredoc+"\n")
		}, heredoc},
		{"printf with JSON-escaped characters", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": `printf '%s\n' '` + printf + `'`}, printf+"\n")
		}, printf},
		{"file written by one call and read by another", func(e *echoTestIntent) {
			e.call("Write", map[string]string{"file_path": "/work/s.txt", "content": written + "\n"}, "File created successfully at: /work/s.txt")
			e.call("Bash", map[string]string{"command": "ls -la /work"}, "total 4\n-rw-r--r-- 1 kali kali 52 Dec  3 12:00 s.txt")
			e.call("Bash", map[string]string{"command": "cat /work/s.txt"}, written+"\n")
		}, written},
		{"echo next to a real output line", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": "echo '" + mixed + "'; uname -a"}, mixed+"\nLinux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux\n")
		}, mixed + "\nLinux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEchoTestIntent(t)
			tc.calls(e)
			p, proved, refusal := e.fact(tc.evidence)
			note, _ := p["provenance_note"].(string)
			if p["provenance"] != "unverified" || !strings.Contains(note, "input of an earlier tool call") {
				t.Errorf("provenance=%v note=%q, want unverified with the input-echo note", p["provenance"], note)
			}
			if proved {
				t.Errorf("echoed fact proved a goal: %q", refusal)
			}
		})
	}
}

// Output the agent did not write is still an observation: a grep result whose
// quoted line is not in the command, and an older real result whose line a
// later command repeats.
func TestFactProvenanceAcceptsToolOutputNotInInput(t *testing.T) {
	e := newEchoTestIntent(t)
	grep := e.call("Bash", map[string]string{"command": "grep -i 'server:' /work/headers.txt"}, "Server: nginx/1.25.3 (Ubuntu)\n")
	p, proved, refusal := e.fact("Server: nginx/1.25.3 (Ubuntu)")
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != "recorded_activity" || int64(got) != grep || !proved {
		t.Fatalf("grep output: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", p["provenance"], p["provenance_activity_id"], proved, refusal, grep)
	}

	scan := e.call("Bash", map[string]string{"command": "redis-cli -h 10.0.0.5 INFO server | head -3"}, "# Server\nredis_version:7.2.4\nredis_mode:standalone_cluster_off")
	e.call("Bash", map[string]string{"command": "echo 'redis_mode:standalone_cluster_off' >> notes.txt"}, "")
	e.call("Bash", map[string]string{"command": "cat notes.txt"}, "redis_mode:standalone_cluster_off\n")
	p, proved, refusal = e.fact("redis_mode:standalone_cluster_off")
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != "recorded_activity" || int64(got) != scan || !proved {
		t.Fatalf("older real output: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", p["provenance"], p["provenance_activity_id"], proved, refusal, scan)
	}
}

// Every evidence line must be in the one tool result the fact is tied to:
// free text next to one real output line, or a line found only in another
// result, leaves the fact unverified. Blank lines and surrounding whitespace
// do not count, and a short line must be a whole output line.
func TestFactProvenanceRequiresEveryEvidenceLine(t *testing.T) {
	const uname = "Linux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux"
	refused := []struct {
		name     string
		evidence string
	}{
		{"free text next to a real line", "HTTP caching headers let clients reuse a response safely.\n" + uname},
		{"short free text", uname + "\npwned"},
		{"short line inside a longer word", "redis_version:7.2.4\nyes"},
		{"lines spread over two results", uname + "\nredis_version:7.2.4"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			e := newEchoTestIntent(t)
			e.call("Bash", map[string]string{"command": "uname -a"}, uname+"\n")
			e.call("Bash", map[string]string{"command": "redis-cli INFO server | head -4"}, "# Server\nredis_version:7.2.4\nyesterday_restart:0\nok\n")
			p, proved, refusal := e.fact(tc.evidence)
			note, _ := p["provenance_note"].(string)
			if p["provenance"] != "unverified" || !strings.Contains(note, "every evidence line") {
				t.Errorf("provenance=%v note=%q, want unverified with the every-line note", p["provenance"], note)
			}
			if proved {
				t.Errorf("fact with an unquoted line proved a goal: %q", refusal)
			}
		})
	}

	e := newEchoTestIntent(t)
	info := e.call("Bash", map[string]string{"command": "redis-cli INFO server | head -4"}, "# Server\nredis_version:7.2.4\n  redis_mode:standalone\nok\n")
	p, proved, refusal := e.fact("  redis_version:7.2.4  \n\nredis_mode:standalone\nok")
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != "recorded_activity" || int64(got) != info || !proved {
		t.Fatalf("whole output lines with blank lines and indentation: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", p["provenance"], p["provenance_activity_id"], proved, refusal, info)
	}

	// A fact stored before this rule, tied to a result that lacks one of its
	// lines, is refused by prove_goal.
	stored, err := e.s.AddNode(db.KindFact, map[string]any{"summary": "redis explained", "evidence": "redis_version:7.2.4\nRedis is the cache the goal asks about.", "confidence": "observed", "provenance": "recorded_activity", "provenance_activity_id": info}, 0, "confirmed", "worker-5", nil)
	if err != nil {
		t.Fatal(err)
	}
	goal := addGuardNode(t, e.s, db.KindGoal, map[string]any{"text": "explain redis"}, "open")
	res := callGuardTool(t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(stored, 10)+`,"reason":"x"}`)
	if !res.IsError || nodeState(t, e.s, goal) != "open" || !strings.Contains(res.Flatten(), "is not in the tool result it is tied to") {
		t.Fatalf("stored fact with free text: want a refusal, got IsError=%v %q", res.IsError, res.Flatten())
	}
}

// A fact the server verified against a recorded tool result is an observation,
// even when the model omits the optional confidence field: the label was the
// only thing the model still had to supply, and local models omit it routinely.
func TestVerifiedFactWithoutConfidenceIsObserved(t *testing.T) {
	e := newEchoTestIntent(t)
	e.call("Bash", map[string]string{"command": "redis-cli INFO server"}, "# Server\nredis_version:7.2.4\n")
	in, _ := json.Marshal(map[string]string{"summary": "redis version", "evidence": "redis_version:7.2.4"})
	out := callGuardTool(t, e.tsx.recordFact(), string(in)).Flatten()
	if !strings.HasPrefix(out, "fact recorded: ") {
		t.Fatalf("record_fact: %q", out)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(out, "fact recorded: "), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	n, err := e.s.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: %v", id, err)
	}
	var payload map[string]any
	_ = json.Unmarshal(n.Payload, &payload)
	if payload["provenance"] != "recorded_activity" || payload["confidence"] != "observed" {
		t.Fatalf("payload provenance=%v confidence=%v, want recorded_activity/observed", payload["provenance"], payload["confidence"])
	}
	goal := addGuardNode(t, e.s, db.KindGoal, map[string]any{"text": "explain redis"}, "open")
	res := callGuardTool(t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(id, 10)+`,"reason":"x"}`)
	if res.IsError || nodeState(t, e.s, goal) != "met" {
		t.Fatalf("verified fact without confidence did not prove the goal: %q", res.Flatten())
	}
}

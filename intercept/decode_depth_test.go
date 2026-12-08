package intercept

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// bashInput marshals a Bash command the way a tool call carries it.
func bashInput(t *testing.T, command string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// wrapShell nests command in levels of `sh -c "..."`, escaping backslashes and
// quotes so the outer level passes the inner text through unchanged. Three
// levels decode fully; four run past the decoder's limit.
func wrapShell(command string, levels int) string {
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	for i := 0; i < levels; i++ {
		command = `sh -c "` + esc.Replace(command) + `"`
	}
	return command
}

// rmDenyRule forbids rm -rf on the command text, as the built-in rule does.
func rmDenyRule() db.InterceptRule {
	return db.InterceptRule{
		ID: 1, Name: "recursive force delete", Enabled: true, Priority: 50,
		MatchTarget: "tool_input", MatchType: "string", Action: "deny",
		Pattern: "rm -rf", Message: "recursive force delete is forbidden",
	}
}

// A Bash command whose nested shell payloads run past the decode limit cannot
// be read, so a deny rule on the command is a possible match: the call asks the
// operator instead of being denied or let through. The `r\m` spelling keeps
// the text the decoder does read from matching the rule, which is the bypass
// this guards against.
func TestNestedPayloadPastDecodeLimitAsks(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{rmDenyRule()})
	command := wrapShell(`r\m -rf /tmp/x`, 4)
	dec, ok := ic.Match("Bash", bashInput(t, command))
	if !ok {
		t.Fatalf("%q: no decision, the deny rule was bypassed past the decode limit", command)
	}
	if dec.Action != "ask" {
		t.Fatalf("%q: action = %q, want ask (never deny and never allow)", command, dec.Action)
	}
	if dec.RuleName != "recursive force delete" {
		t.Errorf("%q: rule = %q, want the deny rule that may match", command, dec.RuleName)
	}
}

// Within the decode limit nothing changes: the fourth payload, at depth three,
// is decoded and meets the deny rule as an ordinary match.
func TestNestedPayloadWithinDecodeLimitDenies(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{rmDenyRule()})
	command := wrapShell(`r\m -rf /tmp/x`, 3)
	dec, ok := ic.Match("Bash", bashInput(t, command))
	if !ok || dec.Action != "deny" {
		t.Fatalf("%q: decision = %+v ok=%v, want deny", command, dec, ok)
	}
}

// An ask rule past the decode limit keeps asking. The possible match only turns
// a deny into an ask; it never turns an ask into anything else.
func TestNestedPayloadPastDecodeLimitKeepsAskRule(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 2, Name: "approve rm -rf", Enabled: true, Priority: 50,
		MatchTarget: "tool_input", MatchType: "string", Action: "ask",
		Pattern: "rm -rf", Message: "approve recursive force delete",
	}})
	command := wrapShell(`r\m -rf /tmp/x`, 4)
	dec, ok := ic.Match("Bash", bashInput(t, command))
	if !ok || dec.Action != "ask" {
		t.Fatalf("%q: decision = %+v ok=%v, want ask", command, dec, ok)
	}
}

// With no deny or ask rule configured, nothing asks. Decoding never widens what
// an allow rule allows, so an allow rule that does not meet the text as written
// still does not meet the command.
func TestNestedPayloadPastDecodeLimitWithoutDenyOrAskAsksNothing(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 3, Name: "allow rm -rf", Enabled: true, Priority: 50,
		MatchTarget: "tool_input", MatchType: "string", Action: "allow",
		Pattern: "rm -rf",
	}})
	command := wrapShell(`r\m -rf /tmp/x`, 4)
	if dec, ok := ic.Match("Bash", bashInput(t, command)); ok {
		t.Fatalf("%q: decision = %+v, want no decision (an allow rule is not widened by decoding)", command, dec)
	}
}

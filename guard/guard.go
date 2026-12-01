// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [built-in] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	targetOnly  bool                   // planner / main agent: built-in deny rules and target gate only, no user rules, no judge, no allow audit
}

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

// NewTargetOnly creates the Guard for the planner and the main agent. Their tool
// calls pass through the platform's built-in deny rules (#124, F11) and then the
// target gate: the user intercept rules and the fallback judge are not extended to
// them, and calls that pass are not written to the audit ring (which keeps the
// worker history of the task's main Guard).
func NewTargetOnly(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic, targetOnly: true}
	g.reg = hook.NewRegistry().On(hook.PreToolUse, g.preToolUse)
	return g
}

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	if g.targetOnly {
		// Not recorded: the audit ring is for the gated worker and chat calls.
		return g.applyIntercept(ctx, ev, toolAuditCommand(ev))
	}
	cmd := toolAuditCommand(ev)
	res := g.applyIntercept(ctx, ev, cmd)
	// Record the final decision only. An allow written before applyIntercept
	// stayed in the ring when the call was later blocked, so Audit() showed a
	// call as allowed that never ran. A built-in-only guard keeps no allow ring:
	// its passes must not mix into the task's worker history.
	if res.Decision != "block" {
		g.record(ev.ToolName, "allow", "", cmd)
	}
	return res
}

// toolAuditCommand extracts the shell-command surface for the audit log: Bash +
// the interactive-shell tools (shell_open's command, shell_send's text). Other
// tools record an empty command.
func toolAuditCommand(ev hook.Event) string {
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Text
	}
	return ""
}

// targetGate is the seam of the approval gate for asset targets. The gate is not
// wired in yet: every call is allowed, and nothing is extracted, resolved, read
// or written.
func (g *Guard) targetGate(_ context.Context, _ hook.Event) hook.Result {
	return hook.Result{}
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
//
// An ExecuteExtraTool call is decided on the tool it dispatches as well: the
// hook never sees that tool's name, so the rules are evaluated on the inner
// name and input, and the stricter of the wrapper and inner decisions applies.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event, cmd string) hook.Result {
	if g.targetOnly && g.interceptor == nil {
		return g.targetGate(ctx, ev)
	}
	if g.interceptor == nil {
		return hook.Result{}
	}
	if g.targetOnly {
		// The planner and the main agent run Bash too (#124, F11): the platform's
		// built-in deny rules apply to them. User rules and the judge stay with the
		// full guard.
		innerTool, innerInput, wrapped := intercept.UnwrapExtraTool(ev.ToolName, ev.Input)
		if dec, ok := g.interceptor.MatchBuiltin(innerTool, innerInput); ok && wrapped {
			ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, innerTool, innerInput, "denied")
			return g.block(ev.ToolName, systemBlockMessage(dec.Message), cmd)
		}
		if dec, ok := g.interceptor.MatchBuiltin(ev.ToolName, ev.Input); ok {
			ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
			return g.block(ev.ToolName, systemBlockMessage(dec.Message), cmd)
		}
		return g.targetGate(ctx, ev)
	}
	// The hook sees ExecuteExtraTool for every deferred custom tool and every MCP
	// tool; the inner name is what actually runs. The rules must decide on that
	// real call. The wrapper's entry in the tool scope covers everything it
	// dispatches, so a rule keyed on the inner name applies even when the inner
	// name is not listed separately.
	innerTool, innerInput, wrapped := intercept.UnwrapExtraTool(ev.ToolName, ev.Input)
	rules := g.interceptor.IsToolEnabled(ev.ToolName)
	innerRules := wrapped && (rules || g.interceptor.IsToolEnabled(innerTool))
	if !rules && !innerRules {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	// The inner call is considered first; the wrapper's own rules follow. The
	// stricter decision of the two wins, so a wrapper rule can never relax the
	// decision on the tool it runs.
	var d ruleDecision
	if innerRules {
		if dec, ok := g.interceptor.Match(innerTool, innerInput); ok {
			d.consider(dec, innerTool, innerInput, true)
		}
	}
	if rules {
		if dec, ok := g.interceptor.Match(ev.ToolName, ev.Input); ok {
			d.consider(dec, ev.ToolName, ev.Input, true)
		} else if !d.ok {
			// No wrapper rule matched. Ask the LLM fallback judge (if enabled); when
			// it is off or unwired, keep current behavior and allow.
			if dec, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input); judged {
				d.consider(dec, ev.ToolName, ev.Input, true)
			}
		}
	}
	if !d.ok {
		return hook.Result{}
	}
	dec := d.dec
	switch dec.Action {
	case "deny":
		// Note: a deny hit does not block for approval; it directly logs a denied entry (visible on the history / task interception pages).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, d.tool, d.input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), cmd)
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, d.tool, d.input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("work cancelled; platform safety controls blocked execution"), cmd)
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, d.tool, d.input) {
			return g.block(ev.ToolName, systemBlockMessage("manual approval not granted (user rejected or approval timed out)"), cmd)
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// actionRank orders a rule action by how restrictive it is.
func actionRank(action string) int {
	switch action {
	case "deny":
		return 3
	case "ask":
		return 2
	case "allow":
		return 1
	}
	return 0
}

// ruleDecision is the winning rule decision of one call, with the tool and the
// input it was decided on: the wrapper (ExecuteExtraTool) or the tool it runs.
type ruleDecision struct {
	dec   intercept.Decision
	tool  string
	input []byte
	ok    bool
}

// consider keeps the stricter decision; on a tie the first one stands.
func (d *ruleDecision) consider(dec intercept.Decision, tool string, input []byte, ok bool) {
	if !ok {
		return
	}
	if !d.ok || actionRank(dec.Action) > actionRank(d.dec.Action) {
		d.dec, d.tool, d.input, d.ok = dec, tool, input, true
	}
}

// systemBlockMessage frames an intercept block as a Red platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("this tool is forbidden" / "user rejected") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[Red platform control, not target defense] This call was intercepted by the platform. " +
		"Reason: " + capBlockReason(reason) + ". This operation is forbidden."
}

// maxBlockReasonRunes bounds the reason a block message carries back to the
// model. Rule messages are operator text and judge reasons can embed command
// input, so a reason has no natural bound; 4000 runes keeps every realistic
// reason whole while one oversized reason cannot flood the context. Only the
// model-facing text is capped: Interceptor.Log stores the raw reason.
const maxBlockReasonRunes = 4000

// capBlockReason returns s unchanged when it has at most maxBlockReasonRunes
// runes, and otherwise its first maxBlockReasonRunes runes and a marker.
func capBlockReason(s string) string {
	n := 0
	for i := range s {
		if n == maxBlockReasonRunes {
			return s[:i] + " …(truncated)"
		}
		n++
	}
	return s
}

// BlockMessage is systemBlockMessage for a caller outside the hook (the custom
// tool test endpoint): a rule block reads the same there as it does to a model.
func BlockMessage(reason string) string { return systemBlockMessage(reason) }

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}

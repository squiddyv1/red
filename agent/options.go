package agent

import (
	"context"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// runInput is the per-run material shared by every agent's session options:
// the rendered system prompt, the tool set, and the directory the run works in.
// Factored out of the four agent entry points so the option sets stay testable
// (see options_equivalence_test.go).
type runInput struct {
	ctx      context.Context // the run's context: it carries the target-gate scope
	system   []string
	boundary int
	tools    []actool.CoreTool
	def      DeferredInfo
	dir      string
	taskID   int64 // the task this run belongs to; 0 for a task-less chat session
}

// agentEnv is the provider and network configuration every session-running
// agent shares: the LLM backend, the recording proxy plus its CA, and the
// web-search selection.
type agentEnv struct {
	prov        llm.Provider
	proxyAddr   string
	proxyCACert string
	web         WebSearchOpts
}

// baseOptions fills the half of agentcore.Options that is identical for every
// agent: provider, system prompt, tools/deferred set, permission bypass, WebFetch
// through the recording proxy, web search, the proxy-aware bash env, and the
// run's working/output directories. Each agent layers on only its own budgets,
// compaction window, todos and settlement.
func (e agentEnv) baseOptions(in runInput) agentcore.Options {
	// WebFetch's redirect policy and dialer read the target-gate scope from the
	// context of each request (net/http keeps the request's values on every hop
	// and passes them to the dial). With the gate off, or a run without a scope,
	// both fall back to the behaviour of today.
	var ctx context.Context
	if in.ctx != nil {
		ctx = in.ctx
	} else {
		ctx = context.Background()
	}
	scope, scoped := intercept.TargetScopeFromContext(ctx)
	gated := scoped && scope.Enabled != nil && scope.Enabled()
	// In sandbox mode WebFetch is part of the task's egress boundary: every
	// connection is validated and pinned by the same policy the worker uses, and
	// the panel recording proxy is bypassed (it is outside the sandbox and would
	// otherwise dial the target unchecked).
	webDial := intercept.PinnedDialer("WebFetch", scoped)
	webProxy := e.proxyAddr
	disableDirect := gated
	checkRedirect := intercept.RedirectCheck("WebFetch")
	if SandboxRequired() {
		if _, ok := SandboxRunInfoFromContext(ctx); ok {
			// Build the policy per dial: the run's scope is re-read from the DB
			// then, so an operator approval/revocation applies mid-run.
			policy := func() *sandbox.EgressPolicy { return EgressPolicyForRun(ctx) }
			webDial = sandboxScopeDialContext(policy, webDial)
			webProxy = ""
			disableDirect = true
			// Through a proxy the sandbox dialer only sees the proxy, so every
			// redirect hop is also checked against the same policy.
			checkRedirect = sandboxRedirectCheck(policy, checkRedirect)
		}
	}
	return agentcore.Options{
		Provider:        e.prov,
		SystemPrompt:    in.system,
		DynamicBoundary: in.boundary,
		Tools:           in.tools,
		DeferredTools:   in.def.Deferred,
		UnlockSet:       in.def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch goes through the recording proxy, so its HTTP is recorded just
		// like curl; loading the proxy CA lets MITM-re-signed HTTPS certs verify
		// normally (rather than disabling verification). Direct when proxy is empty.
		EnableWebFetch: true,
		WebFetchProxy:  webProxy,
		WebFetchCACert: e.proxyCACert,
		// Every redirect hop goes through the target gate, and every connection
		// through its pinned dialer. A client built for a scope never dials
		// without one, and a gated run turns off the direct (no-proxy) retry,
		// which would leave without the proxy.
		WebFetchCheckRedirect:      checkRedirect,
		WebFetchDialContext:        webDial,
		WebFetchDisableDirectRetry: disableDirect,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily
		// needs TavilyKey. WebSearchProxy is a dedicated egress proxy
		// (http/https/socks5), unrelated to the traffic-recording MITM proxy;
		// empty = direct.
		EnableWebSearch:       e.web.Enabled,
		WebSearchBackend:      e.web.Backend,
		BraveSearchAPIKey:     e.web.BraveKey,
		TavilySearchAPIKey:    e.web.TavilyKey,
		DeepSeekSearchBaseURL: e.web.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  e.web.DeepSeekAPIKey,
		DeepSeekSearchModel:   e.web.DeepSeekModel,
		WebSearchProxy:        e.web.Proxy,
		// Bash subcommands' HTTP goes through the recording proxy + trusts its CA by
		// default (tools need no -x/-k). The task env names the task for the local
		// kill switch, so a process that leaves the task directory is still found.
		BashEnv:       taskBashEnv(e.proxyAddr, e.proxyCACert, in.taskID),
		WorkingDir:    in.dir,
		ToolOutputDir: cmdOutDir(in.dir),
		// Frame every text tool result as untrusted data between nonce-tagged
		// markers; on by default, ARTEX_UNTRUSTED_BOUNDARY=0 opts out.
		UntrustedOutputBoundary: untrustedBoundaryEnabled(),
	}
}

// runOptions builds the planner session's agentcore.Options from the fields of
// p and the current run's input. The caller layers the conditional extras
// (transcript, noa) on top.
func (p *Planner) runOptions(in runInput, maxDur time.Duration, settle *harness.Settlement, todos *actool.TodoStore) agentcore.Options {
	opts := agentEnv{prov: p.prov, proxyAddr: p.proxyAddr, proxyCACert: p.proxyCACert, web: p.webSearch}.baseOptions(in)
	opts.MaxTurns = p.maxTurns // 0 = unlimited (configurable in agent management)
	opts.MaxDuration = maxDur  // 0=unlimited; with a deadline = time remaining until it
	opts.Compaction = compactionConfig(p.compactionWindow())
	// Planning todos shared across wake-ups: keep the serial chain across rounds
	// (the session is new; the store isn't).
	opts.Todos = todos
	// Hitting [this round's] turn budget → the SDK runs wrap-up: land what this
	// round has already figured out (dispatch due add_intent, provable prove_goal,
	// record the serial chain in TodoWrite) rather than stopping planning — the
	// planner keeps being woken afterwards. When clamped (by the task deadline),
	// use PromptByReason instead (see wrapupSettlementForTask).
	opts.Settlement = settle
	opts.NonStreaming = p.nonStreaming() // when this profile selects non-streaming, use Provider.Complete
	opts.MaxTokens = p.maxTokens()       // 0 = send no cap; the server default decides
	return opts
}

// runOptions builds the main agent session's agentcore.Options from the fields of
// m and the current run's input. It has no wall-clock budget of its own.
func (m *MainAgent) runOptions(in runInput, settle *harness.Settlement, todos *actool.TodoStore) agentcore.Options {
	opts := agentEnv{prov: m.prov, proxyAddr: m.proxyAddr, proxyCACert: m.proxyCACert, web: m.webSearch}.baseOptions(in)
	opts.MaxTurns = m.maxTurns // 0 = unlimited (configurable in agent management)
	opts.Compaction = compactionConfig(m.compactionWindow())
	// session-level temporary todos (TodoWrite), planning only, dropped on exit
	opts.Todos = todos
	// Hitting the budget (steps) → the SDK runs wrap-up: output a one-line progress
	// summary to the user. Prompt and wrap-up rounds are editable in the backend
	// (default 10 rounds).
	opts.Settlement = settle
	opts.NonStreaming = m.nonStreaming() // when this profile selects non-streaming, use Provider.Complete
	opts.MaxTokens = m.maxTokens()       // 0 = send no cap, the server's default decides
	return opts
}

// runOptions builds the worker session's agentcore.Options from the fields of w
// and the current run's input.
func (w *Worker) runOptions(in runInput, maxDur time.Duration, settle *harness.Settlement, todos *actool.TodoStore) agentcore.Options {
	opts := agentEnv{prov: w.prov, proxyAddr: w.proxyAddr, proxyCACert: w.proxyCACert, web: w.webSearch}.baseOptions(in)
	opts.MaxTurns = w.maxTurns // 0 = unlimited (configurable in agent management)
	// Wall-clock budget, judged at turn boundaries without interrupting mid-flight;
	// 0 = unlimited. When a task-level deadline exists, clamp to min(own budget,
	// time until the deadline) so this run naturally enters wrap-up when the task
	// hits its deadline (see taskclock.go).
	opts.MaxDuration = maxDur
	// Hitting the budget (turns OR duration) → the SDK runs a wrap-up round (with
	// Bash hidden) to write back what's identified, avoiding unfinished tails. When
	// clamped (by the task deadline), use PromptByReason: timeout = task deadline →
	// task-timeout prompt; turns = the turn budget ran out inside the clamped window
	// → fall back to the per-run prompt. Non-clamped stays pure per-run.
	opts.Settlement = settle
	opts.Compaction = compactionConfig(w.compactionWindow()) // long tool-heavy runs stay within the window
	// session-level scratch todos (TodoWrite), pure planning, discarded on exit
	opts.Todos = todos
	opts.NonStreaming = w.nonStreaming() // when this profile selects non-streaming, use Provider.Complete
	opts.MaxTokens = w.maxTokens()       // 0 = send no cap; the server default decides
	return opts
}

// runOptions builds the chat session's agentcore.Options from the fields of c
// and the current run's input. maxTurns/maxDuration are per-turn budgets passed
// by the caller, and ws is the web-search config already gated by the caller's
// per-agent flag.
func (c *ChatAgent) runOptions(in runInput, maxTurns int, maxDur time.Duration, ws WebSearchOpts, settle *harness.Settlement, todos *actool.TodoStore) agentcore.Options {
	opts := agentEnv{prov: c.prov, proxyAddr: c.proxyAddr, proxyCACert: c.proxyCACert, web: ws}.baseOptions(in)
	opts.MaxTurns = maxTurns
	opts.MaxDuration = maxDur
	opts.Compaction = compactionConfig(c.window)
	opts.Todos = todos
	// Hitting the budget (steps) → the SDK runs wrap-up: output a one-line summary.
	// The prompt and wrap-up rounds are editable in the backend per agent key (each
	// custom agent gets its own copy; empty/0 uses the generic default: 10 rounds).
	opts.Settlement = settle
	opts.NonStreaming = c.nonStreaming() // when this profile selects non-streaming, use Provider.Complete
	opts.MaxTokens = c.maxTokens()       // 0 = send no cap, the server's default decides
	return opts
}

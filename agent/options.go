package agent

import (
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// runInput is the per-run material shared by every agent's session options:
// the rendered system prompt, the tool set, and the directory the run works in.
// Factored out of the four agent entry points so the option sets stay testable
// (see options_equivalence_test.go).
type runInput struct {
	system   []string
	boundary int
	tools    []actool.CoreTool
	def      DeferredInfo
	dir      string
}

// runOptions builds the planner session's agentcore.Options from the fields of
// p and the current run's input. The caller layers the conditional extras
// (transcript, noa) on top.
func (p *Planner) runOptions(in runInput, maxDur time.Duration, settle *harness.Settlement, todos *actool.TodoStore) agentcore.Options {
	return agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    in.system,
		DynamicBoundary: in.boundary,
		Tools:           in.tools,
		DeferredTools:   in.def.Deferred,
		UnlockSet:       in.def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // route through the recording proxy for traceability; load the proxy CA to verify MITM-re-signed HTTPS certs
		WebFetchProxy:   p.proxyAddr,
		WebFetchCACert:  p.proxyCACert,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a dedicated egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy; empty = direct.
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash subcommands go through the proxy + trust its CA by default
		WorkingDir:            in.dir,                               // this task's work dir <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(in.dir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=unlimited; with a deadline = time remaining until it
		Compaction:            compactionConfig(p.compactionWindow()),
		// Planning todos shared across wake-ups: keep the serial chain across rounds (the session is new; the store isn't).
		Todos: todos,
		// Hitting [this round's] turn budget → the SDK runs wrap-up: land what this round
		// has already figured out (dispatch due add_intent, provable prove_goal, record the
		// serial chain in TodoWrite) rather than stopping planning — the planner keeps
		// being woken afterwards. When clamped (by the task deadline), use PromptByReason
		// instead (see wrapupSettlementForTask).
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // when this profile selects non-streaming, use Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = send no cap; the server default decides
	}
}

// runOptions builds the main agent session's agentcore.Options from the fields of
// m and the current run's input. It has no wall-clock budget of its own.
func (m *MainAgent) runOptions(in runInput, settle *harness.Settlement, todos *actool.TodoStore) agentcore.Options {
	return agentcore.Options{
		Provider:        m.prov,
		SystemPrompt:    in.system,
		DynamicBoundary: in.boundary,
		Tools:           in.tools,
		DeferredTools:   in.def.Deferred,
		UnlockSet:       in.def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // routed through the recording proxy for tracing; loads the proxy CA to verify MITM-resigned HTTPS certificates
		WebFetchProxy:   m.proxyAddr,
		WebFetchCACert:  m.proxyCACert,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a dedicated egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy; empty = direct.
		EnableWebSearch:       m.webSearch.Enabled,
		WebSearchBackend:      m.webSearch.Backend,
		BraveSearchAPIKey:     m.webSearch.BraveKey,
		TavilySearchAPIKey:    m.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: m.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  m.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   m.webSearch.DeepSeekModel,
		WebSearchProxy:        m.webSearch.Proxy,
		BashEnv:               proxyEnv(m.proxyAddr, m.proxyCACert), // Bash subcommands go through the proxy + trust the CA by default
		WorkingDir:            in.dir,                               // this task's working directory <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(in.dir),
		MaxTurns:              m.maxTurns,                             // 0 = unlimited (configurable in agent management)
		Compaction:            compactionConfig(m.compactionWindow()), // long chats stay within the window
		// session-level temporary todos (TodoWrite), planning only, dropped on exit
		Todos: todos,
		// hitting the budget (steps) → the SDK runs wrap-up: output a one-line progress summary to the user. Prompt and wrap-up rounds are editable in the backend (default 10 rounds).
		Settlement:   settle,
		NonStreaming: m.nonStreaming(), // when this profile selects non-streaming, use Provider.Complete
		MaxTokens:    m.maxTokens(),    // 0 = send no cap, the server's default decides
	}
}

// runOptions builds the worker session's agentcore.Options from the fields of w
// and the current run's input.
func (w *Worker) runOptions(in runInput, maxDur time.Duration, settle *harness.Settlement, todos *actool.TodoStore) agentcore.Options {
	return agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    in.system,
		DynamicBoundary: in.boundary,
		Tools:           in.tools,
		DeferredTools:   in.def.Deferred,
		UnlockSet:       in.def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch goes through the recording proxy, so its HTTP is recorded just like
		// curl; loading the proxy CA lets MITM-re-signed HTTPS certs [verify normally]
		// (rather than disabling verification). Direct when proxy is empty.
		EnableWebFetch: true,
		WebFetchProxy:  w.proxyAddr,
		WebFetchCACert: w.proxyCACert,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a dedicated egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy; empty = direct.
		EnableWebSearch:       w.webSearch.Enabled,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash subcommands' HTTP goes through the recording proxy + trusts its CA by
		// default (tools need no -x/-k).
		BashEnv:    proxyEnv(w.proxyAddr, w.proxyCACert),
		WorkingDir: in.dir,
		MaxTurns:   w.maxTurns, // 0 = unlimited (configurable in agent management)
		// Wall-clock budget, judged at turn boundaries without interrupting mid-flight;
		// 0 = unlimited. When a task-level deadline exists, clamp to min(own budget, time
		// until the deadline) so this run naturally enters wrap-up when the task hits its
		// deadline (see taskclock.go).
		MaxDuration: maxDur,
		// Hitting the budget (turns OR duration) → the SDK runs a wrap-up round (with
		// Bash hidden) to write back what's identified, avoiding unfinished tails.
		// When clamped (by the task deadline), use PromptByReason: timeout = task
		// deadline → task-timeout prompt; turns = the turn budget ran out inside the
		// clamped window → fall back to the per-run prompt. Non-clamped stays pure per-run.
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. The truncation cap uses the SDK default (30000
		// chars).
		ToolOutputDir: cmdOutDir(in.dir),
		Compaction:    compactionConfig(w.compactionWindow()), // long tool-heavy runs stay within the window
		// session-level scratch todos (TodoWrite), pure planning, discarded on exit
		Todos:        todos,
		NonStreaming: w.nonStreaming(), // when this profile selects non-streaming, use Provider.Complete
		MaxTokens:    w.maxTokens(),    // 0 = send no cap; the server default decides
	}
}

// runOptions builds the chat session's agentcore.Options from the fields of c
// and the current run's input. maxTurns/maxDuration are per-turn budgets passed
// by the caller, and ws is the web-search config already gated by the caller's
// per-agent flag.
func (c *ChatAgent) runOptions(in runInput, maxTurns int, maxDur time.Duration, ws WebSearchOpts, settle *harness.Settlement, todos *actool.TodoStore) agentcore.Options {
	return agentcore.Options{
		Provider:        c.prov,
		SystemPrompt:    in.system,
		DynamicBoundary: in.boundary,
		Tools:           in.tools,
		DeferredTools:   in.def.Deferred,
		UnlockSet:       in.def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // routed through the recording proxy for tracing; loads the proxy CA to verify MITM-resigned HTTPS certificates
		WebFetchProxy:   c.proxyAddr,
		WebFetchCACert:  c.proxyCACert,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a dedicated egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy; empty = direct.
		EnableWebSearch:       ws.Enabled,
		WebSearchBackend:      ws.Backend,
		BraveSearchAPIKey:     ws.BraveKey,
		TavilySearchAPIKey:    ws.TavilyKey,
		DeepSeekSearchBaseURL: ws.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  ws.DeepSeekAPIKey,
		DeepSeekSearchModel:   ws.DeepSeekModel,
		WebSearchProxy:        ws.Proxy,
		BashEnv:               proxyEnv(c.proxyAddr, c.proxyCACert), // Bash subcommands go through the proxy + trust the CA by default
		WorkingDir:            in.dir,
		MaxTurns:              maxTurns,
		MaxDuration:           maxDur,
		Compaction:            compactionConfig(c.window),
		Todos:                 todos,
		// large tool output spills to cmd-output/ under the session dir.
		// the truncation cap uses the SDK default (30000 chars of tool.Capture).
		ToolOutputDir: cmdOutDir(in.dir),
		// hitting the budget (steps) → the SDK runs wrap-up: output a one-line summary. The prompt and
		// wrap-up rounds are editable in the backend per agent key
		// (each custom agent gets its own copy; empty/0 uses the generic default: 10 rounds).
		Settlement:   settle,
		NonStreaming: c.nonStreaming(), // when this profile selects non-streaming, use Provider.Complete
		MaxTokens:    c.maxTokens(),    // 0 = send no cap, the server's default decides
	}
}

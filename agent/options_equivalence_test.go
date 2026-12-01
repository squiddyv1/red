package agent

import (
	"context"
	"iter"
	"reflect"
	"testing"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// optionsTestProvider is a never-called provider, only used as a sentinel value
// for the Provider field.
type optionsTestProvider struct{ name string }

func (optionsTestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	panic("optionsTestProvider.Stream must not be called")
}

func (optionsTestProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	panic("optionsTestProvider.Complete must not be called")
}

// optionsSnapshot is a comparable view of the agentcore.Options fields the four
// agents build. Every field the agents set is pinned here, including nil-vs-set
// for pointers and interfaces, so a changed option value fails the test.
type optionsSnapshot struct {
	Provider                   llm.Provider
	SystemPrompt               []string
	DynamicBoundary            int
	Tools                      []actool.CoreTool
	DeferredTools              []string
	UnlockSet                  *actool.UnlockSet
	PermissionMode             permission.Mode
	EnableWebFetch             bool
	WebFetchProxy              string
	WebFetchCACert             string
	WebFetchCheckRedirectSet   bool
	WebFetchDialContextSet     bool
	WebFetchDisableDirectRetry bool
	EnableWebSearch            bool
	WebSearchBackend           string
	BraveSearchAPIKey          string
	TavilySearchAPIKey         string
	DeepSeekSearchBaseURL      string
	DeepSeekSearchAPIKey       string
	DeepSeekSearchModel        string
	WebSearchProxy             string
	BashEnv                    []string
	WorkingDir                 string
	ToolOutputDir              string
	MaxTurns                   int
	MaxDuration                time.Duration
	Compaction                 *compaction.Config
	Todos                      *actool.TodoStore
	Settlement                 *harness.Settlement
	NonStreaming               bool
	MaxTokens                  int
	Transcript                 *transcript.Store
	SessionID                  string
	Hooks                      harness.HookRunner
}

func snapshotOptions(o agentcore.Options) optionsSnapshot {
	return optionsSnapshot{
		Provider:                   o.Provider,
		SystemPrompt:               o.SystemPrompt,
		DynamicBoundary:            o.DynamicBoundary,
		Tools:                      o.Tools,
		DeferredTools:              o.DeferredTools,
		UnlockSet:                  o.UnlockSet,
		PermissionMode:             o.PermissionMode,
		EnableWebFetch:             o.EnableWebFetch,
		WebFetchProxy:              o.WebFetchProxy,
		WebFetchCACert:             o.WebFetchCACert,
		WebFetchCheckRedirectSet:   o.WebFetchCheckRedirect != nil,
		WebFetchDialContextSet:     o.WebFetchDialContext != nil,
		WebFetchDisableDirectRetry: o.WebFetchDisableDirectRetry,
		EnableWebSearch:            o.EnableWebSearch,
		WebSearchBackend:           o.WebSearchBackend,
		BraveSearchAPIKey:          o.BraveSearchAPIKey,
		TavilySearchAPIKey:         o.TavilySearchAPIKey,
		DeepSeekSearchBaseURL:      o.DeepSeekSearchBaseURL,
		DeepSeekSearchAPIKey:       o.DeepSeekSearchAPIKey,
		DeepSeekSearchModel:        o.DeepSeekSearchModel,
		WebSearchProxy:             o.WebSearchProxy,
		BashEnv:                    o.BashEnv,
		WorkingDir:                 o.WorkingDir,
		ToolOutputDir:              o.ToolOutputDir,
		MaxTurns:                   o.MaxTurns,
		MaxDuration:                o.MaxDuration,
		Compaction:                 o.Compaction,
		Todos:                      o.Todos,
		Settlement:                 o.Settlement,
		NonStreaming:               o.NonStreaming,
		MaxTokens:                  o.MaxTokens,
		Transcript:                 o.Transcript,
		SessionID:                  o.SessionID,
		Hooks:                      o.Hooks,
	}
}

// TestAgentRunOptionsMatchSnapshot pins the exact agentcore.Options each of the
// four session-running agents builds from the same inputs. Every field is read
// back from the constructed Options and compared to an explicit expected value,
// so a shared-builder refactor must keep all four option sets identical.
func TestAgentRunOptionsMatchSnapshot(t *testing.T) {
	const (
		proxyAddr = "http://127.0.0.1:18080"
		proxyCA   = "/work/ca.pem"
		workDir   = "/work/tasks/1"
		window    = 123456
		maxTurns  = 42
		maxTokens = 8192
	)
	maxDur := 90 * time.Minute

	prov := optionsTestProvider{name: "sentinel"}
	system := []string{"system-a", "system-b"}
	tools := actool.DefaultTools()
	def := DeferredInfo{
		Deferred: []string{"mcp__server__tool"},
		Unlock:   actool.NewUnlockSet("mcp__server__tool"),
	}
	web := WebSearchOpts{
		Enabled:         true,
		Backend:         "tavily",
		BraveKey:        "brave-key",
		TavilyKey:       "tavily-key",
		Proxy:           "socks5://127.0.0.1:1080",
		DeepSeekBaseURL: "https://deepseek.example/anthropic",
		DeepSeekAPIKey:  "deepseek-key",
		DeepSeekModel:   "deepseek-search",
	}
	in := runInput{ctx: context.Background(), system: system, boundary: 2, tools: tools, def: def, dir: workDir}

	// The bash environment is asserted literally (not via proxyEnv) so the
	// expected value cannot drift with a helper change.
	wantBashEnv := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr,
		"NODE_USE_ENV_PROXY=1",
		"SSL_CERT_FILE=" + proxyCA, "CURL_CA_BUNDLE=" + proxyCA,
		"REQUESTS_CA_BUNDLE=" + proxyCA, "GIT_SSL_CAINFO=" + proxyCA,
		"NODE_EXTRA_CA_CERTS=" + proxyCA,
	}

	want := func(settle *harness.Settlement, todos *actool.TodoStore, maxDuration time.Duration) optionsSnapshot {
		return optionsSnapshot{
			Provider:                   prov,
			SystemPrompt:               system,
			DynamicBoundary:            2,
			Tools:                      tools,
			DeferredTools:              def.Deferred,
			UnlockSet:                  def.Unlock,
			PermissionMode:             permission.ModeBypass,
			EnableWebFetch:             true,
			WebFetchProxy:              proxyAddr,
			WebFetchCACert:             proxyCA,
			WebFetchCheckRedirectSet:   true,
			WebFetchDialContextSet:     true,
			WebFetchDisableDirectRetry: false,
			EnableWebSearch:            true,
			WebSearchBackend:           "tavily",
			BraveSearchAPIKey:          "brave-key",
			TavilySearchAPIKey:         "tavily-key",
			DeepSeekSearchBaseURL:      "https://deepseek.example/anthropic",
			DeepSeekSearchAPIKey:       "deepseek-key",
			DeepSeekSearchModel:        "deepseek-search",
			WebSearchProxy:             "socks5://127.0.0.1:1080",
			BashEnv:                    wantBashEnv,
			WorkingDir:                 workDir,
			ToolOutputDir:              workDir + "/cmd-output",
			MaxTurns:                   maxTurns,
			MaxDuration:                maxDuration,
			Compaction:                 &compaction.Config{ContextWindow: window},
			Todos:                      todos,
			Settlement:                 settle,
			NonStreaming:               true,
			MaxTokens:                  maxTokens,
		}
	}

	resolverOn := func() bool { return true }
	tokens := func() int { return maxTokens }

	planner := NewPlanner(prov, "model", workDir, nil, window, maxTurns)
	planner.proxyAddr, planner.proxyCACert, planner.webSearch = proxyAddr, proxyCA, web
	planner.nonStreamingFn, planner.maxTokensFn = resolverOn, tokens

	mainAgent := NewMainAgent(prov, "model", workDir, nil, window, maxTurns)
	mainAgent.proxyAddr, mainAgent.proxyCACert, mainAgent.webSearch = proxyAddr, proxyCA, web
	mainAgent.nonStreamingFn, mainAgent.maxTokensFn = resolverOn, tokens

	worker := NewWorker(prov, "model", workDir, nil, window, maxTurns)
	worker.proxyAddr, worker.proxyCACert, worker.webSearch = proxyAddr, proxyCA, web
	worker.nonStreamingFn, worker.maxTokensFn = resolverOn, tokens

	chat := NewChatAgent(prov, "model", workDir, nil, window)
	chat.proxyAddr, chat.proxyCACert, chat.webSearch = proxyAddr, proxyCA, web
	chat.nonStreamingFn, chat.maxTokensFn = resolverOn, tokens

	plannerSettle := &harness.Settlement{Prompt: "planner wrap-up"}
	mainSettle := &harness.Settlement{Prompt: "main-agent wrap-up"}
	workerSettle := &harness.Settlement{Prompt: "worker wrap-up"}
	chatSettle := &harness.Settlement{Prompt: "chat wrap-up"}
	plannerTodos, mainTodos, workerTodos, chatTodos := actool.NewTodoStore(), actool.NewTodoStore(), actool.NewTodoStore(), actool.NewTodoStore()

	for _, tc := range []struct {
		name string
		opts agentcore.Options
		want optionsSnapshot
	}{
		{"planner", planner.runOptions(in, maxDur, plannerSettle, plannerTodos), want(plannerSettle, plannerTodos, maxDur)},
		// The main agent has no wall-clock budget of its own.
		{"mainagent", mainAgent.runOptions(in, mainSettle, mainTodos), want(mainSettle, mainTodos, 0)},
		{"worker", worker.runOptions(in, maxDur, workerSettle, workerTodos), want(workerSettle, workerTodos, maxDur)},
		{"chat", chat.runOptions(in, maxTurns, maxDur, web, chatSettle, chatTodos), want(chatSettle, chatTodos, maxDur)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := snapshotOptions(tc.opts)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("options mismatch:\n got: %#v\nwant: %#v", got, tc.want)
			}
		})
	}
}

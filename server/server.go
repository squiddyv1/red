package server

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// BuildVersion is the backend application version, injected from cmd/artex at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "dev" for local builds. Exposed to the frontend via GET /api/health.
var BuildVersion = "dev"

// Server exposes the ARTEX backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	m      *Manager
	engine *Engine
	ctx    context.Context
	// cancel stops ctx and every context derived from it (agent runs, chat
	// turns, scheduler, archive worker, log sink, side-question flush).
	cancel context.CancelFunc
	// Shutdown coordination. workMu guards closed, which fences new background
	// goroutines so workWG.Add can never race workWG.Wait.
	shutdownOnce sync.Once
	workMu       sync.Mutex
	closed       bool
	workWG       sync.WaitGroup

	skillDir string // root directory for skill subdirectories
	jwtKey   []byte // HS256 signing key loaded from / generated into keyDir/jwt.key

	scrubSecrets bool // drop ARTEX_PG_DSN and the API keys from the environment once read (binary only)

	agentEnv agentEnvPolicy // allowlisted environment for agent processes (binary only)

	execPriv  ExecPrivilege   // identity agent processes run under; zero keeps the server's own
	isolation IsolationStatus // result of the startup isolation self-test (isolation.go); zero when not run

	sandboxMode   string        // ARTEX_SANDBOX: required (default) or off
	sandboxClient SandboxClient // artex-runner client; nil when the sandbox is off

	setupMu    sync.Mutex
	setupToken string // one-time token POST /api/auth/init requires; empty when none is active
	// pwdVersion is auth.password_version, a counter. Zero means no password
	// change is stored yet, and any valid token is accepted. pwdState is
	// pwdUnreadable when that counter could not be read; every session is
	// rejected until login reads it again.
	pwdVersion atomic.Int64
	pwdState   atomic.Int32
	// authHashKey and authVersionKey override the settings keys. Empty uses
	// the production keys. Tests set unique keys so a shared database is left alone.
	authHashKey    string
	authVersionKey string

	// Test-only seams for the model URL guard (pgListModels, testLLM). All
	// remain zero/nil in production (strict public-only default; only exact
	// host:port entries in ARTEX_LLM_PRIVATE_ENDPOINTS may resolve to private
	// addresses).
	allowLoopbackModels bool
	modelLookupIP       func(ctx context.Context, host string) ([]netip.Addr, error)
	// seedLookupIP is the test-only seam for seed's goal-target resolution.
	seedLookupIP func(ctx context.Context, host string) ([]netip.Addr, error)

	loginLimit     *loginLimiter  // per-IP attempt limit on POST /api/auth/login
	pwdLimit       *loginLimiter  // attempt limit on POST /api/auth/change-password (IP + session token)
	trustedProxies []netip.Prefix // ARTEX_TRUSTED_PROXIES; see clientIP

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu sync.Mutex

	readyPG readyCache // memoized PostgreSQL probe behind GET /api/ready

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	llmOn     bool
	llmProf   string // active LLM profile name (for llmrec tagging)
	// llmProfileID is the llm_profiles row the global provider was built from
	// (0 = environment-only configuration), used to key breaker health for the
	// global path when failover is off and no Pool records it.
	llmProfileID int64

	// taskChatRuns guards the per-task main-agent run: the chat handler launches
	// the agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. It
	// serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	taskChatRuns *chatRuns
	// convRuns holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run.
	// Aborting a run does NOT touch the P3 trigger queue — the drain goroutine
	// simply proceeds to the next queued fire.
	convRuns *chatRuns

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// to a concurrency limit derived from the agent's policy: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// the agent's last-read policy so the pump never queries the DB while holding queueMu.
	// Distinct agents always run concurrently. Queue is in-memory (matches taskChatRuns); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents caches a per-profile ChatAgent (chat page), keyed by profile id.
	// Built lazily on first use; invalidated when any profile is saved/activated/deleted
	// so edits take effect.
	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile caches ONE provider per LLM profile id so every agent bound or
	// pinned to the same profile shares a single provider instance — hence one rate
	// limiter. applyLLM also resolves the persisted global-active profile through this
	// cache, so global fallback and task chains do not accidentally double the
	// configured request rate. Cleared on profile edits, then repopulated by active reapply.
	provCacheMu   sync.Mutex
	provByProfile map[int64]*provEntry
	provCacheGen  uint64

	// llmHealth is the process-wide circuit-breaker state for LLM failover (failover pool).
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	llmHealth *llmpool.Registry
	// llmHealthSync is the writer behind llmHealth's persistence: one ordered,
	// coalescing queue. Flushed on shutdown before the database closes.
	llmHealthSync *healthSync

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake chan struct{}
	archiveWG   sync.WaitGroup
	side        *sideQuestionState
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string // event body (trigger phrase + tool/args/results etc.); no task description/goal header
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // task description (task-level, same across one task); rendered once when merged
	taskGoal  string // task goal (task-level, same across one task); rendered once when merged
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
	// targetGate: the source task had the target gate on when the event fired; a
	// merged run is gated if any of its fires is. Never carries pins.
	targetGate bool
	// sourceTaskIDs are every task that fired this run (one per item, deduped
	// when merged). The chat turn carries them as a server-owned ctx value so
	// finding tools can scope writes to the originating task(s); empty for
	// interval fires.
	sourceTaskIDs []int64
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string, opts ...Option) *Server {
	// The server's own root: Shutdown cancels it, which is what stops agent runs
	// even when the caller passed context.Background() (tests, CLI embeddings).
	ctx, cancel := context.WithCancel(ctx)
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	health, healthSync := newLLMHealthRegistry(ctx, m.pg)
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, cancel: cancel, skillDir: skillDir, jwtKey: key,
		taskChatRuns: newChatRuns(), convRuns: newChatRuns(),
		triggerQ:      map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, llmHealth: health, llmHealthSync: healthSync,
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1),
		loginLimit: newLoginLimiter(time.Now), pwdLimit: newLoginLimiter(time.Now)}
	m.attachServer(s) // Manager.Close stops the server before it closes the pool
	for _, o := range opts {
		o(s)
	}
	s.engine.SetKillSwitchConfig(dataDir)
	s.engine.SetSandbox(s.sandboxClient, s.sandboxMode, dataDir)
	if s.sandboxMode != "" {
		agent.SetSandboxExecutor(&agent.SandboxExecutor{
			Mode:   s.sandboxMode,
			Runner: s.sandboxClient,
			OnUnavailable: func(taskID string, err error) {
				log.Printf("[sandbox] runner unavailable for task %s (%v): pausing task (no local fallback)", taskID, err)
				task, ok := s.m.Task(taskID)
				if !ok {
					return
				}
				// Share the task-control transition so the persisted pause, the
				// engine and the UI agree, and record the sandbox cause as its own.
				if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortSandboxUnavailable); err != nil {
					log.Printf("[sandbox] task %s pause: %v", taskID, err)
				}
			},
		})
	}
	s.initSetupToken()
	s.loadPasswordVersion()
	s.initSideQuestions()
	// Circuit-breaker thresholds/cooldowns are hot parameters on the failure path; push the global retry policy to the Registry once at startup,
	// and again on every policy save (saveLLMRetryPolicy).
	s.applyRetryPolicy()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	// Wire DB-stored prompt templates into the agents (new design plan §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.PromptOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		}
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.WrapupOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		}
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.WrapupMaxTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		}
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.WrapupTaskTimeoutOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		}
		agent.WrapupTaskTimeoutTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		}
		wireAgentAugment(m.pg, s.skillDir, s.hostTools, s.agentEnv, s.execPriv) // wire visible skills/MCP + traffic/orchestration host tools into the agent toolset
		domainReg := buildDomainReg(m.Assets())
		wireTools(m.pg, domainReg)   // built-in tools table: filter per agent + override description/schema + inject defaults
		seedPrompts(m.pg)            // seed built-in agent default prompt bodies into agent_prompts (only when empty)
		warnBrokenSkills(s.skillDir) // surface skills whose frontmatter silently failed to parse
		s.seedOrchestrationTools()   // seed P2 cross-task orchestration tools into the tools table (bindable per agent)
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		s.goLoop(func() { s.evidenceStore().RunGC(s.ctx) })
		s.seedPythonInterpreter()                       // custom script tool: detect the python interpreter at boot and store it (only when empty)
		s.goLoop(func() { newScheduler(s).Run(s.ctx) }) // P3 trigger scheduling (scheduled/finding/goal events), custom agents only
		// Vulnerability IM push delivery engine. Sits beside the Scheduler but independent: push latency demands (3s)
		// differ from the triggers' business cadence, and neither's failures drag the other down — a stuck push must not affect agent triggers.
		s.goLoop(func() { newNotifier(s).Run(s.ctx) })
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	// Both env readers have now run (NewManager for the DSN, FromEnv above for the
	// keys). Drop the secrets before anything below can spawn a child process:
	// restoring runtimes resumes workers that run shells, and MCP discovery starts
	// stdio servers.
	if s.scrubSecrets {
		ScrubSecretEnv()
	}
	// Fill the tool cache for any enabled MCP that has none yet (notably the
	// seeded browser MCP on first run). Async so it never blocks startup.
	go s.discoverEmptyMCPsOnStartup()
	s.restoreTaskRuntimes()
	s.goRun(s.reconcileConcurrency)
	s.startTaskArchiveWorker()
	s.wireInterceptReviewer() // LLM fallback approval: commands that hit no interception rule go to the model for judgment
	return s
}

// goRun launches fn as a server-owned background goroutine that may run agents or
// write under the data directory. It refuses once Shutdown has started, so its
// WaitGroup Add can never race Shutdown's Wait. Reports whether fn was launched.
func (s *Server) goRun(fn func()) bool {
	s.workMu.Lock()
	if s.closed {
		s.workMu.Unlock()
		return false
	}
	s.workWG.Add(1)
	s.workMu.Unlock()
	go func() {
		defer s.workWG.Done()
		fn()
	}()
	return true
}

// goLoop is goRun for a long-lived loop the server starts at boot.
func (s *Server) goLoop(fn func()) { s.goRun(fn) }

// Shutdown stops this server's background work and waits for it to return.
//
// The server cancels its root context (agent runs, chat turns, scheduler,
// archive worker, side-question flush, log sink and health writer all derive
// from it), then drains the engine's planner/worker goroutines and every
// server-owned run goroutine. When it returns no goroutine started by this
// server can still create or write files under the data directory or issue a
// database write, so the caller may close the directory and the pool. It is
// idempotent.
func (s *Server) Shutdown() {
	if s == nil {
		return
	}
	s.shutdownOnce.Do(func() {
		s.workMu.Lock()
		s.closed = true
		s.workMu.Unlock()
		if s.cancel != nil {
			s.cancel()
		}
		s.engine.Shutdown()
		s.workWG.Wait()
		s.archiveWG.Wait()
		// The health writer exits on ctx cancellation; wait for its final flush
		// before the caller closes the database.
		s.FlushLLMHealth()
		if s.side != nil && s.side.done != nil {
			<-s.side.done
		}
	})
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
func (s *Server) restoreTaskRuntimes() {
	m := s.m
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		if n, _ := t.Store.ResetRunningIntents(); n > 0 {
			log.Printf("[engine] task %s reset %d leftover running intents to open", t.ID, n)
		}
		if lifecycle.Paused {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
		// Task-level timeout: start a deadline coordinator for every non-terminal task with a timeout, independent of the planner/worker
		// loop — inactive tasks also get wrapped up on time after a restart (an already-passed deadline runs the wrap-up sequence immediately).
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
		}
	}
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused loops remain idle; queued tasks are admitted below as slots allow.
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			s.engine.Run(s.ctx, t)
		}
	}
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 1200 fallback when no DB or no row, matching schema).
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 1200
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerSideRoutes(mux)

	s.registerAuthRoutes(mux)
	s.registerSystemRoutes(mux)
	s.registerTaskRoutes(mux)
	s.registerWorkspaceRoutes(mux)
	s.registerTaskControlRoutes(mux)
	s.registerLLMRoutes(mux)
	s.registerAssetRoutes(mux)
	s.registerCompanyRoutes(mux)
	s.registerExplorationRoutes(mux)
	s.registerOpsRoutes(mux)
	s.registerTrafficRoutes(mux)
	s.registerCommandRoutes(mux)
	s.registerLLMRecordRoutes(mux)
	s.registerSettingsRoutes(mux)
	s.registerNotifyRoutes(mux)
	s.registerReportRoutes(mux)
	s.registerChatRoutes(mux)
	s.registerTaskDeleteRoutes(mux)
	s.registerConversationRoutes(mux)
	s.registerAgentRoutes(mux)
	s.registerToolRoutes(mux)
	s.registerMCPRoutes(mux)
	s.registerSyncRoutes(mux)
	s.registerSkillRoutes(mux)
	s.registerVisibilityRoutes(mux)
	s.registerProfileRoutes(mux)
	s.registerLLMModelRoutes(mux)
	s.registerInterceptRoutes(mux)

	// /api/* goes through CORS + JWT; everything else is served by the embedded
	// frontend (public — auth is enforced client-side and on the API). With the
	// no-embed build the webui handler just 404s (run `next dev` separately).
	api := cors(s.requireAuth(mux))
	root := http.NewServeMux()
	root.Handle("/api/", api)
	webui := s.webuiHandler()
	root.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Document-only headers; the shared ones come from securityHeaders.
		consoleHeaders(w.Header())
		webui.ServeHTTP(w, r)
	})
	// limitRequestBody caps every body before a handler reads it, and
	// securityHeaders wraps the whole tree so no route can forget the headers.
	return s.securityHeaders(limitRequestBody(root))
}

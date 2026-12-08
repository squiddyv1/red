// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// targetScopeCtxKey is a separate unexported key type for the target-gate scope.
type targetScopeCtxKey struct{}

// DefaultTargetWaitBound is how long a gated tool call may wait for a human
// decision on an unpinned target before it fails with the request left open.
const DefaultTargetWaitBound = 300 * time.Second

// TargetScope is what an approval for an asset target is bound to: one task
// (TaskID) or one conversation (ConversationID), never both. Enabled reports the
// scope's opt-in flag and is read on every gated call; nil means the gate is off.
// WaitBound caps the wait for a human decision; 0 means never wait. Interceptor
// is the one that owns the gate of this session, so that code holding only a
// context (an HTTP redirect callback) can reach it.
type TargetScope struct {
	TaskID         string
	ConversationID int64
	Enabled        func() bool
	WaitBound      time.Duration
	Interceptor    *Interceptor
}

// WithTargetScope returns a child context carrying the target-gate scope of the
// session that runs on it.
func WithTargetScope(ctx context.Context, s TargetScope) context.Context {
	return context.WithValue(ctx, targetScopeCtxKey{}, s)
}

// TargetScopeFromContext extracts the target-gate scope (ok is false if absent).
func TargetScopeFromContext(ctx context.Context) (s TargetScope, ok bool) {
	s, ok = ctx.Value(targetScopeCtxKey{}).(TargetScope)
	return s, ok
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
// bad marks a deny or ask rule whose pattern does not compile: it matches every
// call, as a deny.
type compiledRule struct {
	db.InterceptRule
	re  *regexp.Regexp
	bad bool
}

// pendingManager tracks in-flight approval requests via per-waiter channels. A
// classic ask has one waiter; a target request can have several (every call
// that names the same host waits on the same row).
type pendingManager struct {
	mu sync.Mutex
	ch map[int64][]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64][]chan bool{}} }

// add registers one more waiter for id and returns its channel.
func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = append(p.ch[id], ch)
	p.mu.Unlock()
	return ch
}

// resolve wakes every waiter of id with the decision.
func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	waiters := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	for _, ch := range waiters {
		ch <- allowed
	}
}

// remove takes one waiter's channel out; the other waiters of id stay.
func (p *pendingManager) remove(id int64, ch chan bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	waiters := p.ch[id]
	for n, w := range waiters {
		if w == ch {
			waiters = append(waiters[:n:n], waiters[n+1:]...)
			break
		}
	}
	if len(waiters) == 0 {
		delete(p.ch, id)
		return
	}
	p.ch[id] = waiters
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	loadFailed   bool            // the last load failed; its error has been logged
	pending      *pendingManager
	reviewer     Reviewer // nil = LLM fallback judge not wired
	// afterPendingRegistered, when set, runs after the pending row and its
	// channel exist and just before HandleAsk blocks. Test hook only: nil in
	// production.
	afterPendingRegistered func(pendingID int64)
	// upstreamProxy reports whether target traffic leaves through an upstream
	// egress proxy (nil = no). Injected by the server layer.
	upstreamProxy func() bool
	// toolProxy reports whether one tool's own configuration routes its traffic
	// through a proxy (nil = no). Injected by the server layer.
	toolProxy func(string) bool
	// derivedExempt lists the endpoints of the platform's own services (nil =
	// none). Injected by the server layer. See SetDerivedExemptions.
	derivedExempt func() []string
	// targets is what the target gate reads and writes; resolve resolves the
	// names it checks. firstUse holds the exemptions and pin versions whose first
	// use this process has logged.
	targets  targetStore
	resolve  *resolveCache
	firstUse sync.Map
	// dial is the base dialer of PinnedDialer: every connection it lets through
	// is opened here. See SetBaseDialer.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// SetUpstreamProxyCheck installs the function that reports whether an upstream
// egress proxy is configured. Behind one the proxy chooses the address it
// connects to, so a target approval given while it is set is name-only.
func (i *Interceptor) SetUpstreamProxyCheck(f func() bool) {
	i.mu.Lock()
	i.upstreamProxy = f
	i.mu.Unlock()
}

// SetToolProxyCheck installs the function that reports whether a tool sends its
// own traffic through a proxy. The proxy then chooses the address it connects
// to, so a target approval for that call is name-only. Passing nil disables it.
func (i *Interceptor) SetToolProxyCheck(f func(string) bool) {
	i.mu.Lock()
	i.toolProxy = f
	i.mu.Unlock()
}

// nameOnly reports whether a proxy chooses the address this call connects to:
// the upstream egress proxy (the recording proxy or the global one) or the
// tool's own proxy. Such a call can never be bound to an approved address.
func (i *Interceptor) nameOnly(toolName string) bool {
	i.mu.RLock()
	proxied, toolProxy := i.upstreamProxy, i.toolProxy
	i.mu.RUnlock()
	return proxied != nil && proxied() || toolProxy != nil && toolProxy(toolName)
}

// directHopKey marks a check or a connection the platform opens itself to a
// named hop. A custom HTTP tool's own proxy is one: the tool dials the proxy
// directly, and the proxy, not ARTEX, connects to the target, so its pins bind
// the addresses the decision compared, never the name alone.
type directHopKey struct{}

// WithDirectHop marks ctx as a direct connection to the hop being checked or
// dialled: the target gate does not treat its pins as name-only.
func WithDirectHop(ctx context.Context) context.Context {
	return context.WithValue(ctx, directHopKey{}, true)
}

func DirectHop(ctx context.Context) bool {
	v, _ := ctx.Value(directHopKey{}).(bool)
	return v
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
	// ExecuteExtraTool dispatches MCP and deferred tools, and Monitor starts a
	// background command; both execute third-party or shell commands, so they
	// belong in the default gate with the rest.
	"ExecuteExtraTool", "Monitor",
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager(),
		targets: dbTargetStore{d}, resolve: newResolveCache(systemResolver{}), dial: baseDial}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
}

// loadLocked reads the rules and the enabled-tools setting. It installs both or,
// when either read fails, neither: the callers then fail closed (IsToolEnabled
// answers true, the matchers deny). The error is logged once per outage.
func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	var val string
	var ok bool
	if err == nil {
		val, ok, err = i.db.GetSetting("intercept_enabled_tools")
	}
	if err != nil {
		if !i.loadFailed {
			i.loadFailed = true
			log.Printf("[intercept] the rule store cannot be read; every tool call is denied until it can: %v", err)
		}
		return err
	}
	i.loadFailed = false
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				if r.Action != "deny" && r.Action != "ask" {
					continue // an allow rule with a bad pattern allows nothing
				}
				// A deny or ask rule that cannot be evaluated must not fail open.
				cr.bad, cr.Action = true, "deny"
				cr.Message = "intercept rule [" + r.Name + "] has a pattern that does not compile; calls are blocked until the rule is fixed or disabled"
			} else {
				cr.re = re
			}
		}
		out = append(out, cr)
	}
	i.cached = out

	// Enabled-tools set from settings, falling back to hard-coded defaults.
	i.enabledTools = enabledToolsFromSetting(val, ok)
	return nil
}

// storeUnreadableDecision is what the matchers answer when the rules cannot be
// loaded: a deny, so that a call is never let through unchecked.
func storeUnreadableDecision() Decision {
	return Decision{Action: "deny", Message: "the intercept rules could not be loaded, so the call cannot be checked; it is blocked until the rule store is readable again"}
}

// enabledToolsFromSetting maps the stored intercept_enabled_tools value to the
// gate's set. A malformed value must not silently disable the gate, so it falls
// back to the same defaults as an unset setting.
func enabledToolsFromSetting(val string, ok bool) map[string]bool {
	m := make(map[string]bool, len(defaultEnabledTools))
	for _, n := range defaultEnabledTools {
		m[n] = true
	}
	if !ok {
		return m
	}
	var names []string
	if json.Unmarshal([]byte(val), &names) != nil {
		return m
	}
	m = make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules(). When the set cannot be loaded it answers true for every
// tool, so the call reaches the rule path, where Match denies it.
func (i *Interceptor) IsToolEnabled(name string) bool {
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			return true
		}
	}
	return i.enabledTools[name]
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return nil, fmt.Errorf("intercept_enabled_tools is not valid JSON: %w", err)
	}
	return names, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
)

// Judge default values.
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeFailAction       = "allow"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled           bool   `json:"enabled"`
	ProfileID         int64  `json:"profile_id"` // 0 = follow active/default
	Prompt            string `json:"prompt"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	FailAction        string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"` // allow|deny
}

// judgeConfig reads the judge configuration from settings, applying defaults for
// missing/invalid keys. Read fresh on each fallback judgement — the LLM call that
// follows dwarfs a few KV reads, and freshness avoids a cache-invalidation path.
func (i *Interceptor) judgeConfig() JudgeConfig {
	c := JudgeConfig{
		Enabled:           i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:         int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:    i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:        i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds: i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:  i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	return nil
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a terminal verdict, or
// (Decision{}, false) when the fallback is disabled or not wired (caller then
// keeps the current behavior: allow). On model error or an unparseable reply it
// falls back to the configured FailAction. Ask verdicts carry the human-approval
// timeout so the existing HandleAsk consumes them unchanged.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	cfg := i.judgeConfig()
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	if !cfg.Enabled || rv == nil {
		return Decision{}, false
	}

	cctx := ctx
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	input, contextErr := BuildReviewInput(cctx, tool, arguments)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	if contextErr != nil {
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "review context incomplete, manual confirmation required: " + contextErr.Error()}
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	if err != nil {
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model review failed, applying failure policy: " + err.Error()}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model output unparsable, applying failure policy"}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[model] " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, "[model]") {
		out.Message = "[model] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "allow"
	case "deny":
		return "block"
	case "ask":
		return "escalated to manual approval"
	default:
		return action
	}
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches. When the rules cannot be loaded it
// returns a deny.
//
// A deny or ask rule that may match a Bash command whose nested payloads run
// past the decode limit (rulePossible) asks, see possibleDecision; a later rule
// that actually matches still decides when it denies, since a deny is stricter
// than that ask.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil {
		return storeUnreadableDecision(), true
	}
	var possible *Decision
	for _, r := range rules {
		switch ruleMatchState(r, toolName, input) {
		case ruleMatched:
			if possible != nil && r.Action != "deny" {
				// A possible match is an ask; it is stricter than an allow or
				// ask that would let the call run at once.
				continue
			}
			return ruleDecision(r), true
		case rulePossible:
			if possible == nil {
				d := possibleDecision(r)
				possible = &d
			}
		}
	}
	if possible != nil {
		return *possible, true
	}
	return Decision{}, false
}

// ruleDecision builds the decision of a rule that matches.
func ruleDecision(r compiledRule) Decision {
	msg := r.Message
	if msg == "" {
		msg = defaultMessage(r.Action, r.Name)
	}
	configJSON, _ := json.Marshal(r.InterceptRule)
	return Decision{
		RuleName: r.Name, ConfigDigest: digestInput(configJSON),
		Action:         r.Action,
		Message:        msg,
		RuleID:         r.ID,
		TimeoutEnabled: r.TimeoutEnabled,
		TimeoutSeconds: r.TimeoutSeconds,
		TimeoutAction:  r.TimeoutAction,
	}
}

// possibleDecision answers a deny or ask rule that may match a Bash command
// whose nested payloads run past the decode limit: part of the command is only
// known when it runs. An ask rule asks as configured. A deny rule asks too, and
// its timeout action is deny: the command may or may not be the rule's, and
// denying outright would also refuse every ordinary command nested this deeply
// with no way to let one through, while the ask still runs nothing without an
// operator's approval.
func possibleDecision(r compiledRule) Decision {
	d := ruleDecision(r)
	if r.Action == "deny" {
		d.Action = "ask"
		d.TimeoutAction = "deny"
	}
	d.Message = "intercept rule [" + r.Name + "] may match this command: a nested shell payload runs past the decode limit, manual approval required"
	return d
}

// builtinRulePrefix marks the rules seeded by the platform (db.seedDefaultInterceptRules
// and its later migrations).
const builtinRulePrefix = "[built-in]"

// MatchBuiltin is Match restricted to the built-in deny rules: the enabled rules
// whose name starts with "[built-in]" and whose action is deny, on the tools that
// enter the rule system. It returns the first match in priority order. User rules,
// allow and ask rules, and the judge are not consulted. The planner and the main
// agent use it (#124, F11). An interceptor without a database and without loaded
// rules matches nothing.
func (i *Interceptor) MatchBuiltin(toolName string, input []byte) (Decision, bool) {
	i.mu.RLock()
	loaded := i.cached != nil
	i.mu.RUnlock()
	if !loaded && i.db == nil {
		return Decision{}, false
	}
	if !i.IsToolEnabled(toolName) {
		return Decision{}, false
	}
	rules, err := i.rules()
	if err != nil {
		return storeUnreadableDecision(), true // fail closed, like Match: an unreadable store must not let the call through
	}
	for _, r := range rules {
		if r.Action != "deny" || !strings.HasPrefix(r.Name, builtinRulePrefix) || !ruleMatches(r, toolName, input) {
			continue
		}
		msg := r.Message
		if msg == "" {
			msg = defaultMessage(r.Action, r.Name)
		}
		configJSON, _ := json.Marshal(r.InterceptRule)
		return Decision{
			RuleName: r.Name, ConfigDigest: digestInput(configJSON),
			Action:  r.Action,
			Message: msg,
			RuleID:  r.ID,
		}, true
	}
	return Decision{}, false
}

// ruleMatch is how a rule relates to one tool call.
type ruleMatch int

const (
	ruleNoMatch ruleMatch = iota
	// rulePossible: a deny or ask rule on the command text may match, because
	// the Bash command holds a nested shell payload past the decode limit that
	// could run the rule's command. It is an ask, never a deny or an allow.
	rulePossible
	ruleMatched
)

// ruleMatches reports whether r matches the call. rulePossible is not a match:
// a caller with no approval path (MatchBuiltin) must not turn it into a deny.
func ruleMatches(r compiledRule, toolName string, input []byte) bool {
	return ruleMatchState(r, toolName, input) == ruleMatched
}

// ruleMatchState is ruleMatches keeping a deny or ask rule that may match a
// command the decoder could not fully read apart from one that matches.
func ruleMatchState(r compiledRule, toolName string, input []byte) ruleMatch {
	if r.bad {
		return ruleMatched
	}
	var subject string
	switch r.MatchTarget {
	case "tool_name":
		subject = toolName
	case "tool_input":
		subject = string(input)
	default:
		return ruleNoMatch
	}
	if textRuleMatches(r, subject) {
		return ruleMatched
	}
	// Bash runs a command only after it removes quotes and backslashes and
	// decodes $'...', so r\m -rf runs rm -rf. A deny or ask rule also meets the
	// command decoded that way; an allow rule meets the text as written only,
	// so decoding never widens what it allows.
	if r.MatchTarget != "tool_input" || (r.Action != "deny" && r.Action != "ask") {
		return ruleNoMatch
	}
	decoded, ok, truncated := bashDecodedInput(toolName, input)
	if !ok {
		return ruleNoMatch
	}
	if textRuleMatches(r, decoded) {
		return ruleMatched
	}
	if truncated {
		return rulePossible
	}
	return ruleNoMatch
}

// textRuleMatches matches a regex or string rule against subject.
func textRuleMatches(r compiledRule, subject string) bool {
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(subject)
	}
	return strings.Contains(subject, r.Pattern)
}

// bashDecodedInput returns the input of a Bash call with the command replaced
// by the simple commands the shell runs, joined by "; ", each word decoded as
// the shell decodes it (quote and backslash removal, line continuations,
// ANSI-C $'...'), so a text rule written for "rm -rf" also meets r\m -rf. A
// word that holds an expansion is kept as written. ok is false for another
// tool, or when the command is empty or does not parse. truncated reports that
// a nested shell payload past maxShellDecodeDepth was left unread.
func bashDecodedInput(toolName string, input []byte) (string, bool, bool) {
	if toolName != "Bash" {
		return "", false, false
	}
	var in map[string]json.RawMessage
	if json.Unmarshal(input, &in) != nil {
		return "", false, false
	}
	var command string
	if json.Unmarshal(in["command"], &command) != nil || strings.TrimSpace(command) == "" {
		return "", false, false
	}
	decoded, ok, truncated := decodeShellCommand(command)
	if !ok {
		return "", false, false
	}
	marshal := func(v any) (string, bool) {
		var sb strings.Builder
		enc := json.NewEncoder(&sb)
		enc.SetEscapeHTML(false)
		if enc.Encode(v) != nil {
			return "", false
		}
		return strings.TrimSpace(sb.String()), true
	}
	cmdJSON, ok := marshal(decoded)
	if !ok {
		return "", false, false
	}
	in["command"] = json.RawMessage(cmdJSON)
	// "; " and not a newline: JSON writes a newline as \n, and its "n" would
	// glue to the next word (no word boundary before "rm" in "\nrm"). No HTML
	// escaping, so < > & read as they do in the input as written.
	out, ok := marshal(in)
	return out, ok, truncated
}

// maxShellDecodeDepth bounds how many nested shell -c or eval payloads the
// decoder follows. A payload past it is left unread and the decode is
// truncated, which makes a deny or ask rule a possible match that asks.
const maxShellDecodeDepth = 3

// decodeShellCommand decodes one Bash command the way the shell reads it: it
// splits it into simple commands, removes quotes and backslashes, decodes
// $'...' in each word, and follows the payload of a shell -c option or eval.
// Commands are joined with "; " and their words with a single space.
// Expansions are kept as written. ok is false when a quote is not closed;
// truncated reports that a nested payload was not followed.
func decodeShellCommand(s string) (string, bool, bool) {
	return decodeShellCommandDepth(s, 0)
}

// decodeShellCommandDepth is decodeShellCommand plus the depth of nested shell
// payloads already followed.
func decodeShellCommandDepth(s string, depth int) (string, bool, bool) {
	var cmds, words []string
	var word []byte
	inWord := false
	truncated := false
	flushWord := func() {
		if inWord {
			words = append(words, string(word))
			word = word[:0]
			inWord = false
		}
	}
	flushCmd := func() {
		flushWord()
		if len(words) > 0 {
			cmds = append(cmds, strings.Join(words, " "))
			if payload, ok := shellPayload(words); ok && strings.TrimSpace(payload) != "" {
				if depth < maxShellDecodeDepth {
					nested, ok, nestedTruncated := decodeShellCommandDepth(payload, depth+1)
					truncated = truncated || nestedTruncated
					if ok {
						cmds = append(cmds, nested)
					}
				} else {
					// The payload may run the rule's command; nothing the
					// decoder read shows it, so it is left undecided.
					truncated = true
				}
			}
			words = nil
		}
	}
	// redirect reads one redirection at i, whose target the shell opens rather
	// than passes as a word. The parsed form has no redirection, so a redirect
	// whose > was JSON-escaped in the input as written is not read twice here.
	redirect := func(i int) int {
		// A file descriptor written against the operator (2>, 1>>) is part of
		// the redirection, not a command word.
		if inWord && allDigits(string(word)) {
			word = word[:0]
			inWord = false
		}
		flushWord()
		for i < len(s) && strings.IndexByte("<>|&", s[i]) >= 0 {
			i++
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		return skipRedirectTarget(s, i)
	}
	i := 0
	for i < len(s) {
		c := s[i]
		switch c {
		case ' ', '\t', '\r':
			flushWord()
			i++
		case '\n':
			flushCmd()
			i++
		case ';', '|', '(', ')':
			// Control operators end the current simple command. Shell syntax
			// grouped here is only ever a separator for a text rule.
			flushCmd()
			i++
			for i < len(s) && s[i] == c {
				i++
			}
		case '&':
			if i+1 < len(s) && s[i+1] == '>' {
				i = redirect(i)
				continue
			}
			flushCmd()
			i++
			for i < len(s) && s[i] == '&' {
				i++
			}
		case '<', '>':
			i = redirect(i)
		case '#':
			if inWord {
				word = append(word, c)
				i++
				continue
			}
			// A comment runs to the end of the line; the newline still ends the
			// command.
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case '\\':
			if i+1 < len(s) && s[i+1] == '\n' {
				// A backslash-newline is a line continuation: both bytes go
				// away and the word continues.
				i += 2
				continue
			}
			if i+1 < len(s) {
				word = append(word, s[i+1])
				inWord = true
				i += 2
				continue
			}
			i++
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", false, false
			}
			word = append(word, s[i+1:i+1+j]...)
			inWord = true
			i += j + 2
		case '"':
			val, next, ok := decodeDoubleQuoted(s, i)
			if !ok {
				return "", false, false
			}
			word = append(word, val...)
			inWord = true
			i = next
		case '$':
			if i+1 < len(s) && s[i+1] == '\'' {
				val, next, ok := decodeANSIQuoted(s, i+1)
				if !ok {
					return "", false, false
				}
				word = append(word, val...)
				inWord = true
				i = next
				continue
			}
			if i+1 < len(s) && s[i+1] == '"' {
				// $"..." is a double-quoted string.
				i++
				continue
			}
			end := scanExpansion(s, i)
			word = append(word, s[i:end]...)
			inWord = true
			i = end
		case '`':
			end, ok := scanBacktick(s, i)
			if !ok {
				return "", false, false
			}
			word = append(word, s[i:end]...)
			inWord = true
			i = end
		default:
			word = append(word, c)
			inWord = true
			i++
		}
	}
	flushCmd()
	if len(cmds) == 0 {
		return "", false, false
	}
	return strings.Join(cmds, "; "), true, truncated
}

// shellPayload returns the command line a simple command runs through a shell
// -c option or eval, given the decoded words of that command. A command name
// may carry a path prefix, and wrappers such as sudo or env may precede it.
func shellPayload(words []string) (string, bool) {
	words = dropAssignments(words)
	for len(words) > 0 {
		switch pathBase(words[0]) {
		case "sh", "bash", "dash", "zsh", "ksh", "ash", "mksh":
			return shellCPayload(words[1:])
		case "eval":
			if len(words) > 1 {
				return strings.Join(words[1:], " "), true
			}
			return "", false
		case "sudo", "env", "nohup", "command", "exec", "timeout", "nice", "setsid":
			words = skipWrapper(words)
		default:
			return "", false
		}
	}
	return "", false
}

// shellCPayload returns the argument of a -c option found in a shell's option
// list, alone or inside a cluster such as -lc or -ec.
func shellCPayload(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || a == "-" || !strings.HasPrefix(a, "-") {
			return "", false
		}
		if strings.HasPrefix(a, "--") {
			// Long options take their value inline or, for these two, next.
			if a == "--rcfile" || a == "--init-file" {
				i++
			}
			continue
		}
		for j := 1; j < len(a); j++ {
			switch a[j] {
			case 'c':
				if i+1 < len(args) {
					return args[i+1], true
				}
				return "", false
			case 'o', 'O':
				// -o option-name and -O shopt-option take the rest of the
				// cluster as their value, or the next word when it ends here.
				if j+1 == len(a) {
					i++
				}
				j = len(a)
			}
		}
	}
	return "", false
}

// skipWrapper drops the wrapper command and its own arguments, returning the
// words of the command it runs.
func skipWrapper(words []string) []string {
	name := pathBase(words[0])
	args := words[1:]
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") && args[i] != "-" {
		opt := args[i]
		i++
		if opt != "--" && wrapperOptionTakesArg(name, opt) && i < len(args) {
			i++
		}
	}
	if name == "timeout" && i < len(args) {
		// timeout's first operand is the duration, not the command.
		i++
	}
	if name == "env" {
		for i < len(args) && isAssignment(args[i]) {
			i++
		}
	}
	return args[i:]
}

// wrapperOptionTakesArg reports whether a wrapper option consumes the next
// word. An option written as --name=value or -n5 already carries its value.
func wrapperOptionTakesArg(wrapper, opt string) bool {
	if strings.IndexByte(opt, '=') >= 0 {
		return false
	}
	switch wrapper {
	case "sudo":
		switch opt {
		case "-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from",
			"-h", "--host", "-r", "--role", "-t", "--type", "-U", "--other-user",
			"-T", "--command-timeout", "-R", "--chroot", "-D", "--chdir":
			return true
		}
	case "env":
		switch opt {
		case "-u", "--unset", "-C", "--chdir", "-S", "--split-string":
			return true
		}
	case "timeout":
		switch opt {
		case "-s", "--signal", "-k", "--kill-after":
			return true
		}
	case "nice":
		switch opt {
		case "-n", "--adjustment":
			return true
		}
	case "exec":
		return opt == "-a"
	}
	return false
}

// dropAssignments drops leading NAME=value words, which the shell applies
// before it runs the command.
func dropAssignments(words []string) []string {
	for len(words) > 0 && isAssignment(words[0]) {
		words = words[1:]
	}
	return words
}

// isAssignment reports whether w is a NAME=value assignment word.
func isAssignment(w string) bool {
	i := strings.IndexByte(w, '=')
	if i <= 0 {
		return false
	}
	for j := 0; j < i; j++ {
		c := w[j]
		switch {
		case c == '_', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case j > 0 && c >= '0' && c <= '9':
		default:
			return false
		}
	}
	return true
}

// pathBase returns the last path element of a command word.
func pathBase(w string) string {
	if i := strings.LastIndexByte(w, '/'); i >= 0 {
		return w[i+1:]
	}
	return w
}

// skipRedirectTarget returns the index after the target word of a redirection
// whose operator ends at i. A duplicated descriptor (&1) is consumed with it.
func skipRedirectTarget(s string, i int) int {
	if i < len(s) && s[i] == '&' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i
	}
	for i < len(s) {
		switch c := s[i]; c {
		case ' ', '\t', '\r', '\n', ';', '|', '&', '(', ')', '<', '>':
			return i
		case '\\':
			if i+1 < len(s) {
				i += 2
				continue
			}
			return i + 1
		case '\'':
			k := strings.IndexByte(s[i+1:], '\'')
			if k < 0 {
				return len(s)
			}
			i += k + 2
		case '"':
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				i++
			}
			if i < len(s) {
				i++
			}
		case '$':
			if i+1 < len(s) && (s[i+1] == '{' || s[i+1] == '(') {
				i = scanExpansion(s, i)
				continue
			}
			i++
		case '`':
			if end, ok := scanBacktick(s, i); ok {
				i = end
				continue
			}
			i++
		default:
			i++
		}
	}
	return i
}

// allDigits reports whether s is one or more decimal digits.
func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// decodeDoubleQuoted decodes one "..." word body, starting at the opening
// quote: a backslash keeps only $, `, " and \ from being literal (and removes
// a line continuation); expansions are kept as written.
func decodeDoubleQuoted(s string, i int) (string, int, bool) {
	var b strings.Builder
	i++
	for i < len(s) {
		switch c := s[i]; c {
		case '"':
			return b.String(), i + 1, true
		case '\\':
			if i+1 >= len(s) {
				b.WriteByte('\\')
				i++
				continue
			}
			switch n := s[i+1]; n {
			case '$', '`', '"', '\\':
				b.WriteByte(n)
				i += 2
			case '\n':
				i += 2
			default:
				b.WriteByte('\\')
				i++
			}
		case '$':
			if i+1 < len(s) && (s[i+1] == '{' || s[i+1] == '(') {
				end := scanExpansion(s, i)
				b.WriteString(s[i:end])
				i = end
				continue
			}
			b.WriteByte(c)
			i++
		case '`':
			if end, ok := scanBacktick(s, i); ok {
				b.WriteString(s[i:end])
				i = end
				continue
			}
			b.WriteByte(c)
			i++
		default:
			b.WriteByte(c)
			i++
		}
	}
	return "", i, false
}

// decodeANSIQuoted decodes one $'...' word body, starting at the opening
// quote.
func decodeANSIQuoted(s string, i int) (string, int, bool) {
	j := i + 1
	for j < len(s) {
		if s[j] == '\\' {
			j += 2
			continue
		}
		if s[j] == '\'' {
			return unescapeANSIC(s[i+1 : j]), j + 1, true
		}
		j++
	}
	return "", 0, false
}

// unescapeANSIC decodes the body of a $'...' string as Bash does: \a \b \e \E
// \f \n \r \t \v \\ \' \" \?, octal \nnn, \xHH, \uHHHH, \UHHHHHHHH and \cX.
// An unknown escape is kept as written, backslash included.
func unescapeANSIC(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			sb.WriteByte(s[i])
			continue
		}
		i++
		switch e := s[i]; e {
		case 'a':
			sb.WriteByte('\a')
		case 'b':
			sb.WriteByte('\b')
		case 'e', 'E':
			sb.WriteByte(0x1b)
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'v':
			sb.WriteByte('\v')
		case '\\', '\'', '"', '?':
			sb.WriteByte(e)
		case 'c':
			if i+1 < len(s) {
				i++
				sb.WriteByte(s[i] & 0x1f)
			} else {
				sb.WriteString(`\c`)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 16)
			sb.WriteByte(byte(v))
			i = j - 1
		case 'x', 'u', 'U':
			digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
			j := i + 1
			for j < len(s) && j <= i+digits && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0 {
				j++
			}
			if j == i+1 {
				sb.WriteByte('\\')
				sb.WriteByte(e)
				continue
			}
			v, _ := strconv.ParseUint(s[i+1:j], 16, 32)
			if e == 'x' {
				sb.WriteByte(byte(v))
			} else {
				sb.WriteRune(rune(v))
			}
			i = j - 1
		default:
			sb.WriteByte('\\')
			sb.WriteByte(e)
		}
	}
	return sb.String()
}

// scanExpansion returns the end of the expansion that starts at s[i] ('$').
// The expansion is kept as written, so a separator inside it is not a command
// boundary.
func scanExpansion(s string, i int) int {
	j := i + 1
	if j >= len(s) {
		return len(s)
	}
	switch s[j] {
	case '{':
		depth := 0
		for k := j; k < len(s); k++ {
			switch s[k] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return k + 1
				}
			}
		}
		return len(s)
	case '(':
		return scanDollarParen(s, i)
	}
	if isNameByte(s[j]) {
		for j < len(s) && isNameByte(s[j]) {
			j++
		}
		return j
	}
	// $?, $$, $#, $@, $*, $!, $-, $0 (a digit is a name byte above).
	return j + 1
}

// scanDollarParen returns the end of the $(...) or $((...)) expansion at s[i].
func scanDollarParen(s string, i int) int {
	depth := 0
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return j + 1
			}
		case '\\':
			j++
		case '\'':
			k := strings.IndexByte(s[j+1:], '\'')
			if k < 0 {
				return len(s)
			}
			j += k + 1
		case '"':
			for j++; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' {
					j++
				}
			}
		case '`':
			k := strings.IndexByte(s[j+1:], '`')
			if k < 0 {
				return len(s)
			}
			j += k + 1
		}
	}
	return len(s)
}

// scanBacktick returns the end of the `...` expansion at s[i].
func scanBacktick(s string, i int) (int, bool) {
	for j := i + 1; j < len(s); j++ {
		if s[j] == '\\' {
			j++
			continue
		}
		if s[j] == '`' {
			return j + 1, true
		}
	}
	return 0, false
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "intercept rule [" + name + "] forbids executing this tool"
	case "ask":
		return "intercept rule [" + name + "] requires user approval, please wait"
	default:
		return ""
	}
}

// SetRulesForTest installs rules (in priority order) as the loaded rule set,
// with the default intercept-enabled tools, on an interceptor that may have no
// database. It is a test seam for the guard package, which cannot reach the
// unexported cache; production code loads the rules from the database.
func (i *Interceptor) SetRulesForTest(rules []db.InterceptRule) {
	out := []compiledRule{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				panic("SetRulesForTest: bad pattern " + r.Pattern)
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	tools := make(map[string]bool, len(defaultEnabledTools))
	for _, n := range defaultEnabledTools {
		tools[n] = true
	}
	i.mu.Lock()
	i.cached, i.enabledTools = out, tools
	i.mu.Unlock()
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	if i.db == nil {
		return // no store to record into (e.g. SetRulesForTest)
	}
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID, ch)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}
	if i.afterPendingRegistered != nil {
		i.afterPendingRegistered(pendingID)
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("tool %s requests approval (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	if !dec.TimeoutEnabled {
		// No timeout: wait indefinitely until user decides or worker stops.
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			return i.cancelPending(pendingID, audit)
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveInterceptBy(pendingID, "timeout", action, "approval timed out, applying timeout policy", "system", "", "")
		if err != nil {
			return false
		}
		if !resolved {
			return i.decidedAllows(pendingID)
		}
		return allowed
	case <-ctx.Done():
		return i.cancelPending(pendingID, audit)
	}
}

// decidedAllows reports whether a request that was no longer pending when we
// tried to settle it was decided as an approval. Timeout and cancellation both
// yield to a decision that raced with them instead of overwriting it.
func (i *Interceptor) decidedAllows(pendingID int64) bool {
	detail, err := i.db.GetInterceptDetail(pendingID)
	return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
}

// cancelPending settles a pending approval after the worker context was
// cancelled. A decision committed concurrently wins, exactly as it does on the
// timeout path: the row is read back and the approval is honored rather than
// overwritten with "work cancelled".
func (i *Interceptor) cancelPending(pendingID int64, audit *db.InterceptAudit) bool {
	resolved, err := i.db.ResolveInterceptBy(pendingID, "denied", "deny", "work cancelled", "system", "", "")
	if err == nil && !resolved {
		return i.decidedAllows(pendingID)
	}
	_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "work cancelled before execution", false)
	return false
}

var ErrAlreadyDecided = errors.New("approval already decided or does not exist; please refresh the list")

// ErrTargetAddressBlocked reports an approval whose name resolved to an address
// an asset block rule refuses. Nothing is pinned and the request is closed as
// denied by the system; the error wraps ErrAlreadyDecided, as a system denial of
// a click does.
var ErrTargetAddressBlocked = errors.New("the approved name resolves to an address an asset block rule refuses")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
// approver (subject of the session token) and remoteAddr identify the human
// behind the decision; they are recorded in the row's audit. On a target
// request "allowed" also pins the addresses the request displayed (for a name
// requested without addresses, the addresses it resolves to on approval), and
// both values go to the pin: a human decision is the only thing that creates a
// pin.
func (i *Interceptor) Decide(pendingID int64, allowed bool, approver, remoteAddr string) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "user rejected execution"
	if allowed {
		action, reason = "allow", "user approved execution"
	}
	targetKey, err := i.db.TargetRequestKey(pendingID)
	if err != nil {
		return err
	}
	var resolved bool
	if targetKey != "" {
		var addrs *db.TargetAddresses
		if allowed {
			if addrs, err = i.resolveApprovedName(pendingID); err != nil {
				return err
			}
		}
		_, resolved, err = i.db.ResolveTargetRequestWith(pendingID, allowed, approver, remoteAddr, addrs)
	} else {
		resolved, err = i.db.ResolveInterceptBy(pendingID, status, action, reason, "human", approver, remoteAddr)
	}
	if errors.Is(err, db.ErrTargetGateDisabled) {
		i.pending.resolve(pendingID, false)
		return ErrAlreadyDecided
	}
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}

// resolveApprovedName resolves the name of a target request the gate raised by
// name only, now that a human approved it, and returns the addresses to pin.
// It returns nil for any other request: those pin the addresses they display.
// A name that does not resolve is refused like a request without addresses, and
// the request stays open.
func (i *Interceptor) resolveApprovedName(pendingID int64) (*db.TargetAddresses, error) {
	detail, err := i.db.GetInterceptDetail(pendingID)
	if err != nil || detail == nil || detail.Audit == nil || len(detail.Audit.Targets) != 1 {
		return nil, err
	}
	t := detail.Audit.Targets[0]
	if t.Kind != TargetDomain || len(t.ResolvedIPs) != 0 {
		return nil, nil
	}
	res, err := i.resolve.lookup(context.Background(), t.Host, true)
	if err != nil {
		return nil, fmt.Errorf("%w: %s did not resolve after the approval (%v)", db.ErrTargetPinEmpty, t.Host, err)
	}
	// The addresses meet the asset block rules before anything is pinned, as
	// the gate matches every address it resolves. One blocked address refuses
	// the whole approval: a partial pin would cover a name that still answers
	// it, and a block opens no request, so the request is closed as denied by
	// the system instead of left open for an approval that can never pin.
	ref, err := detailScope(detail)
	if err != nil {
		return nil, err
	}
	rules, err := i.targets.BlockRules(ref)
	if err != nil {
		return nil, fmt.Errorf("the asset rules could not be read: %w", err)
	}
	ct := &checkedTarget{Target: Target{Kind: t.Kind, Host: t.Host, Port: t.Port}, ips: res.ips}
	if rule, hit := blockRule(rules, ct); hit {
		reason := fmt.Sprintf("%s resolved on approval to %s, and an asset rule blocks it, so nothing was pinned. %s",
			ct.Target, strings.Join(res.ips, ", "), rule.Reason())
		if _, err := i.settleTargetRequest(pendingID, "denied", reason); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w: %s", ErrAlreadyDecided, ErrTargetAddressBlocked, reason)
	}
	return &db.TargetAddresses{IPs: res.ips, Resolver: i.resolve.name(), ResolvedAt: res.at}, nil
}

// detailScope is the scope of a target request row.
func detailScope(d *db.InterceptDetail) (db.TargetScopeRef, error) {
	if d.TaskID != nil {
		id, err := strconv.ParseInt(*d.TaskID, 10, 64)
		if err != nil {
			return db.TargetScopeRef{}, fmt.Errorf("target request %d: task id %q: %w", d.ID, *d.TaskID, err)
		}
		return db.TargetScopeRef{TaskID: id}, nil
	}
	if d.ConversationID != nil {
		return db.TargetScopeRef{ConversationID: *d.ConversationID}, nil
	}
	return db.TargetScopeRef{}, fmt.Errorf("target request %d names no scope", d.ID)
}

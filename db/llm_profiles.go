package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ---------- LLM profiles ----------

type LLMProfile struct {
	ID            int64   `json:"id"`
	Name          string  `json:"name"`
	Format        string  `json:"format"`
	BaseURL       string  `json:"base_url,omitempty"`
	Proxy         string  `json:"proxy,omitempty"` // LLM outbound proxy (http/https only; SOCKS5 is refused by the address guard); empty = direct
	Model         string  `json:"model"`
	APIKey        string  `json:"-"` // never serialized to UI
	APIKeyHint    string  `json:"api_key_hint,omitempty"`
	RatePerSecond float64 `json:"rate_per_second"`
	RatePerMinute float64 `json:"rate_per_minute"`
	// ContextWindowK is the model's context window in K tokens, used to size
	// compaction thresholds. 0 = use a 200K default; capped at 1000 (1M).
	ContextWindowK int `json:"context_window_k"`
	// ThinkingType independently controls the thinking "switch" (thinking.type):
	// "" = do not send (default); "disabled" = explicitly off; "enabled" = on.
	// Decoupled from ReasoningEffort.
	ThinkingType string `json:"thinking_type"`
	// ReasoningEffort independently controls the thinking "intensity":
	// "" = do not send (default); "low"/"medium"/"high"/"xhigh"/"max" = the
	// corresponding intensity. See agent.Config.NewProvider.
	ReasoningEffort string `json:"reasoning_effort"`
	IsDefault       bool   `json:"is_default"`
	// Priority orders the failover chain: higher goes first. The ACTIVE profile
	// (IsDefault) always heads the chain regardless of this value.
	Priority int `json:"priority"`
	// PoolExclude=true keeps this profile out of the failover chain — it stays
	// usable when an agent/task binds it explicitly, it just never gets picked up
	// as a fallback target.
	PoolExclude bool `json:"pool_exclude"`
	// Streaming selects the wire protocol: true (default) = streaming (SSE);
	// false = real non-streaming (stream:false, single JSON response via
	// Provider.Complete). Non-streaming sidesteps flaky gateway SSE at the cost of
	// live in-run progress. Maps to agent.Config.Stream.
	Streaming bool `json:"streaming"`
	// MaxTokens caps a single reply's output in tokens. 0 = send no cap and let
	// the endpoint's own default apply (the historical behaviour). Unlike
	// ContextWindowK — the model's total capacity, used locally to size compaction
	// — this value travels with every request.
	MaxTokens int `json:"max_tokens"`
	// MaxTokensField picks the request key carrying MaxTokens, for format
	// "openai" only: "" = max_tokens (default); "max_completion_tokens" = the
	// newer key, which OpenAI's reasoning models require and whose budget covers
	// reasoning tokens plus visible output. Ignored by anthropic and
	// openai-responses, which name the field themselves.
	MaxTokensField string `json:"max_tokens_field"`
	// SessionHeaderKey, when non-empty, names a custom HTTP header sent on every
	// request built from this profile; its value is the current run's session id
	// (chat conversation / worker intent). For gateways that key prompt caching
	// or sticky routing off a session-id header. "" = not sent. Maps to
	// agent.Config.SessionHeaderKey.
	SessionHeaderKey string `json:"session_header_key"`
	// UserAgent, when non-empty, overrides the User-Agent header on every outbound
	// request built from this profile. "" = don't override (keep the default UA);
	// old profiles behave exactly as before. Maps to agent.Config.UserAgent.
	UserAgent string `json:"user_agent"`
	// Cost ledger: EUR per 1M tokens (0 = unset; cost is computed only when a
	// price is set). Set through the same profile API/SaveProfile path.
	PriceInputPerM      float64 `json:"price_input_per_m,omitempty"`
	PriceOutputPerM     float64 `json:"price_output_per_m,omitempty"`
	PriceCacheReadPerM  float64 `json:"price_cache_read_per_m,omitempty"`
	PriceCacheWritePerM float64 `json:"price_cache_write_per_m,omitempty"`
	// Retry overrides this profile's share of the retry ladder. Zero value =
	// inherit the global policy (LLMRetryPolicy), so an untouched profile behaves
	// exactly as before. See RetryOverride.
	Retry RetryOverride `json:"retry"`
}

// RetryOverride is one profile's optional override of the three retry layers
// that are per-endpoint: connect (connection setup) / empty (empty response) /
// same-provider safety window (stream). Each rule's zero value means "inherit
// the global policy"; see RetryRule for the -1 / 0 / >0 semantics.
type RetryOverride struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
}

// profileColumnParts is the single source of the llm_profiles read column order.
// profileCols (list reads) serves api_key_hint; profileColsKey (single-row loads)
// swaps element profileAPIKeyCol for api_key. Everything else is shared, so a new
// column is added here once, and TestProfileColsAlign keeps scanProfile's
// destinations in step with this list.
var profileColumnParts = []string{
	"id", "name", "format", "COALESCE(base_url,'')", "COALESCE(proxy,'')", "model",
	"COALESCE(api_key_hint,'')", // profileAPIKeyCol
	"rate_per_second", "rate_per_minute", "context_window_k", "COALESCE(reasoning_effort,'')",
	"is_default", "priority", "pool_exclude", "COALESCE(thinking_type,'')", "COALESCE(streaming,true)",
	"COALESCE(max_tokens,0)", "COALESCE(max_tokens_field,'')", "COALESCE(session_header_key,'')",
	"COALESCE(retry_connect_attempts,0)", "COALESCE(retry_connect_interval_ms,0)",
	"COALESCE(retry_empty_attempts,0)", "COALESCE(retry_empty_interval_ms,0)",
	"COALESCE(retry_stream_attempts,0)", "COALESCE(retry_stream_interval_ms,0)",
	"COALESCE(price_input_per_m,0)", "COALESCE(price_output_per_m,0)",
	"COALESCE(price_cache_read_per_m,0)", "COALESCE(price_cache_write_per_m,0)",
	"COALESCE(user_agent,'')",
}

// profileAPIKeyCol is the only position where profileCols and profileColsKey differ.
const profileAPIKeyCol = 6

func profileColsWithAPIKey(withKey bool) string {
	if !withKey {
		return strings.Join(profileColumnParts, ",")
	}
	parts := make([]string, len(profileColumnParts))
	copy(parts, profileColumnParts)
	parts[profileAPIKeyCol] = "COALESCE(api_key,'')"
	return strings.Join(parts, ",")
}

var (
	profileCols    = profileColsWithAPIKey(false)
	profileColsKey = profileColsWithAPIKey(true)
)

// profileScanDest returns the scan destinations for one row in profileColumnParts
// order; into receives the api key or its hint depending on the column list used.
func profileScanDest(into *string, p *LLMProfile) []any {
	return []any{&p.ID, &p.Name, &p.Format, &p.BaseURL, &p.Proxy, &p.Model, into,
		&p.RatePerSecond, &p.RatePerMinute, &p.ContextWindowK, &p.ReasoningEffort, &p.IsDefault, &p.Priority, &p.PoolExclude, &p.ThinkingType, &p.Streaming,
		&p.MaxTokens, &p.MaxTokensField, &p.SessionHeaderKey,
		&p.Retry.Connect.Attempts, &p.Retry.Connect.IntervalMS,
		&p.Retry.Empty.Attempts, &p.Retry.Empty.IntervalMS,
		&p.Retry.Stream.Attempts, &p.Retry.Stream.IntervalMS,
		&p.PriceInputPerM, &p.PriceOutputPerM, &p.PriceCacheReadPerM, &p.PriceCacheWritePerM,
		&p.UserAgent}
}

func scanProfile(sc interface{ Scan(...any) error }, into *string, p *LLMProfile) error {
	if err := sc.Scan(profileScanDest(into, p)...); err != nil {
		return err
	}
	// The proxy and the key are sealed at rest; both column lists carry the
	// proxy, only profileColsKey carries the key (profileCols serves the hint).
	var err error
	if p.Proxy, err = openSecret(colLLMProxy, p.Proxy); err != nil {
		return err
	}
	if into == &p.APIKey {
		p.APIKey, err = openSecret(colLLMKey, p.APIKey)
	}
	return err
}

func (d *DB) ListProfiles() ([]*LLMProfile, error) {
	rows, err := d.Query(`SELECT ` + profileCols + ` FROM llm_profiles ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LLMProfile
	for rows.Next() {
		var p LLMProfile
		if err := scanProfile(rows, &p.APIKeyHint, &p); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// ActiveProfile returns the default (active) profile with its api key, or nil.
func (d *DB) ActiveProfile() (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(d.QueryRow(`SELECT `+profileColsKey+` FROM llm_profiles WHERE is_default LIMIT 1`), &p.APIKey, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// ProfileByID returns one profile with its api key by id, or nil if not found.
// Used to run a task on a specific (non-default) LLM profile.
func (d *DB) ProfileByID(id int64) (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(d.QueryRow(`SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1`, id), &p.APIKey, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// PoolProfiles returns the failover chain in run order, api keys included: the
// active profile first, then every other usable profile that isn't excluded, by
// priority DESC (id ASC to stay stable). Profiles without an api key can't serve
// a request — except Ollama ('ollama'), which is a keyless local server — so
// they never enter the chain. The ordering IS the policy — callers walk the
// slice front to back.
func (d *DB) PoolProfiles() ([]*LLMProfile, error) {
	rows, err := d.Query(`SELECT ` + profileColsKey + ` FROM llm_profiles
WHERE (COALESCE(api_key,'') <> '' OR format='ollama') AND (is_default OR NOT pool_exclude)
ORDER BY is_default DESC, priority DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LLMProfile
	for rows.Next() {
		var p LLMProfile
		if err := scanProfile(rows, &p.APIKey, &p); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// SaveProfile inserts (id==0) or updates a profile. Empty apiKey on update keeps existing.
func (d *DB) SaveProfile(p *LLMProfile) (int64, error) {
	// Pasted keys can carry surrounding whitespace; every reader that goes
	// through ConfigFrom trims, so store the trimmed form or the raw value
	// leaks into paths that assign it directly (the llm/test fallback).
	p.APIKey = strings.TrimSpace(p.APIKey)
	hint := p.APIKeyHint
	if len(p.APIKey) >= 4 {
		hint = "…" + p.APIKey[len(p.APIKey)-4:]
	}
	// Both credential columns are sealed at rest (an empty value stays empty and
	// lands as NULL through NULLIF).
	key, err := sealSecret(colLLMKey, p.APIKey)
	if err != nil {
		return 0, err
	}
	proxy, err := sealSecret(colLLMProxy, p.Proxy)
	if err != nil {
		return 0, err
	}
	r := p.Retry.Clamped()
	if p.ID == 0 {
		var id int64
		err := d.QueryRow(`INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,rate_per_second,rate_per_minute,context_window_k,reasoning_effort,priority,pool_exclude,thinking_type,streaming,max_tokens,max_tokens_field,session_header_key,retry_connect_attempts,retry_connect_interval_ms,retry_empty_attempts,retry_empty_interval_ms,retry_stream_attempts,retry_stream_interval_ms,user_agent)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25) RETURNING id`,
			p.Name, p.Format, p.BaseURL, proxy, p.Model, key, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent).Scan(&id)
		if err == nil {
			_, err = d.saveProfilePrices(id, p)
		}
		return id, err
	}
	if p.APIKey == "" {
		_, err := d.Exec(`UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,rate_per_second=$6,rate_per_minute=$7,context_window_k=$8,reasoning_effort=$9,priority=$10,pool_exclude=$11,thinking_type=$12,streaming=$13,max_tokens=$14,max_tokens_field=$15,session_header_key=$16,retry_connect_attempts=$17,retry_connect_interval_ms=$18,retry_empty_attempts=$19,retry_empty_interval_ms=$20,retry_stream_attempts=$21,retry_stream_interval_ms=$22,user_agent=$23 WHERE id=$24`,
			p.Name, p.Format, p.BaseURL, proxy, p.Model, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
			r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent, p.ID)
		if err == nil {
			_, err = d.saveProfilePrices(p.ID, p)
		}
		return p.ID, err
	}
	_, err = d.Exec(`UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,api_key=$6,api_key_hint=$7,rate_per_second=$8,rate_per_minute=$9,context_window_k=$10,reasoning_effort=$11,priority=$12,pool_exclude=$13,thinking_type=$14,streaming=$15,max_tokens=$16,max_tokens_field=$17,session_header_key=$18,retry_connect_attempts=$19,retry_connect_interval_ms=$20,retry_empty_attempts=$21,retry_empty_interval_ms=$22,retry_stream_attempts=$23,retry_stream_interval_ms=$24,user_agent=$25 WHERE id=$26`,
		p.Name, p.Format, p.BaseURL, proxy, p.Model, key, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
		r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent, p.ID)
	if err == nil {
		_, err = d.saveProfilePrices(p.ID, p)
	}
	return p.ID, err
}

// saveProfilePrices writes the cost-ledger columns (kept out of the three main
// statements so the pricing surface stays one small, auditable write).
func (d *DB) saveProfilePrices(id int64, p *LLMProfile) (sql.Result, error) {
	return d.Exec(`UPDATE llm_profiles SET price_input_per_m=($1),price_output_per_m=($2),price_cache_read_per_m=($3),price_cache_write_per_m=($4) WHERE id=$5`,
		p.PriceInputPerM, p.PriceOutputPerM, p.PriceCacheReadPerM, p.PriceCacheWritePerM, id)
}

var (
	ErrActiveLLMProfileDelete      = errors.New("cannot delete the active LLM profile; activate another profile first")
	ErrLLMProfileReferencesChanged = errors.New("LLM profile references changed while deleting; retry the request")
	ErrLLMProfileNotFound          = errors.New("LLM profile not found")
)

func (d *DB) DeleteProfile(id int64) error {
	return d.DeleteProfileContext(context.Background(), id)
}

// profileDeleteOutcome is what one deleteProfile attempt did. It replaces a bare
// bool whose true meant "retry" — too easy to invert at the call site.
type profileDeleteOutcome int

const (
	// profileDeleteComplete: the attempt ran to completion (deleted the profile,
	// or returned ErrLLMProfileNotFound / ErrActiveLLMProfileDelete).
	profileDeleteComplete profileDeleteOutcome = iota
	// profileDeleteNeedsRetry: a reference was committed after the initial lock
	// scan; roll back and try again.
	profileDeleteNeedsRetry
)

// DeleteProfileContext removes a non-default profile while preserving the task
// failover cursor. Reference changes are retried because a task, agent, or
// conversation may start pointing at the profile between the initial scan and
// the profile row lock. A bound prevents a continuously changing workload from
// keeping an HTTP request alive forever.
func (d *DB) DeleteProfileContext(ctx context.Context, id int64) error {
	const (
		maxAttempts = 8
		maxDuration = 15 * time.Second
	)
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		outcome, err := d.deleteProfile(ctx, id)
		if err != nil || outcome == profileDeleteComplete {
			return err
		}
	}
	return fmt.Errorf("%w: profile %d", ErrLLMProfileReferencesChanged, id)
}

// affectedProfileTask is a task whose explicit failover chain contains the
// profile being deleted.
type affectedProfileTask struct {
	id        int64
	position  int
	wasActive bool
}

func (d *DB) deleteProfile(ctx context.Context, id int64) (profileDeleteOutcome, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return profileDeleteComplete, err
	}
	defer tx.Rollback()

	// Reference setters lock their task/agent/conversation row before an
	// llm_profiles row can be locked by a foreign-key check. Keep deletion in the
	// same order: the old profile -> child order deadlocked with a setter's child
	// -> profile order. Sorting also gives concurrent profile deletions a stable
	// order when their chains overlap multiple tasks.
	lockedTasks, err := lockProfileReferenceRows(ctx, tx, `SELECT t.id
FROM tasks t
WHERE t.llm_profile_id=$1
   OR t.active_llm_profile_id=$1
   OR EXISTS (
       SELECT 1 FROM task_llm_profiles x
       WHERE x.task_id=t.id AND x.profile_id=$1
   )
ORDER BY t.id
FOR UPDATE OF t`, id)
	if err != nil {
		return profileDeleteComplete, err
	}
	lockedAgents, err := lockProfileReferenceRows(ctx, tx, `SELECT id FROM agents
WHERE llm_profile_id=$1
ORDER BY id
FOR UPDATE`, id)
	if err != nil {
		return profileDeleteComplete, err
	}
	lockedConversations, err := lockProfileReferenceRows(ctx, tx, `SELECT id FROM conversations
WHERE llm_profile_id=$1
ORDER BY id
FOR UPDATE`, id)
	if err != nil {
		return profileDeleteComplete, err
	}

	var isDefault bool
	if err := tx.QueryRowContext(ctx, `SELECT is_default FROM llm_profiles WHERE id=$1 FOR UPDATE`, id).Scan(&isDefault); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return profileDeleteComplete, ErrLLMProfileNotFound
		}
		return profileDeleteComplete, err
	}
	if isDefault {
		return profileDeleteComplete, ErrActiveLLMProfileDelete
	}

	// A task may have committed a new reference after the first statement took
	// its snapshot but before this transaction acquired the profile lock. The
	// profile lock now prevents further references; retry if that committed task
	// was not part of the task-first lock set. Never acquire a new task lock while
	// holding the profile lock, because that would recreate the inversion.
	refs, err := profileReferences(ctx, tx, id)
	if err != nil {
		return profileDeleteComplete, err
	}
	for _, ref := range refs {
		locked := false
		switch ref.kind {
		case "task":
			_, locked = lockedTasks[ref.id]
		case "agent":
			_, locked = lockedAgents[ref.id]
		case "conversation":
			_, locked = lockedConversations[ref.id]
		}
		if !locked {
			return profileDeleteNeedsRetry, nil
		}
	}

	affected, err := affectedProfileTasks(ctx, tx, id)
	if err != nil {
		return profileDeleteComplete, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM llm_profiles WHERE id=$1`, id); err != nil {
		return profileDeleteComplete, err
	}
	// Only a successor after the deleted cursor is eligible. If there is none,
	// clear the explicit chain so the task falls back to its Agent/global provider;
	// profiles before a manually selected cursor must never be revived.
	for _, task := range affected {
		if !task.wasActive {
			if _, err := tx.ExecContext(ctx, `UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id); err != nil {
				return profileDeleteComplete, err
			}
			continue
		}
		var next int64
		err := tx.QueryRowContext(ctx, `SELECT profile_id FROM task_llm_profiles
WHERE task_id=$1 AND position>$2 AND status='ready'
ORDER BY position
LIMIT 1`, task.id, task.position).Scan(&next)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return profileDeleteComplete, err
		}
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM task_llm_profiles WHERE task_id=$1`, task.id); err != nil {
				return profileDeleteComplete, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tasks
SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, task.id); err != nil {
				return profileDeleteComplete, err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, task.id, next); err != nil {
			return profileDeleteComplete, err
		}
	}
	if err := tx.Commit(); err != nil {
		return profileDeleteComplete, err
	}
	return profileDeleteComplete, nil
}

// profileReference is one row that references a profile.
type profileReference struct {
	kind string
	id   int64
}

// profileReferences lists every task/agent/conversation currently pointing at
// the profile. The caller owns the transaction; rows are closed here.
func profileReferences(ctx context.Context, tx *sql.Tx, profileID int64) ([]profileReference, error) {
	rows, err := tx.QueryContext(ctx, `SELECT ref_kind, ref_id FROM (
	SELECT 'task'::text AS ref_kind, t.id AS ref_id
FROM tasks t
WHERE t.llm_profile_id=$1
   OR t.active_llm_profile_id=$1
   OR EXISTS (
       SELECT 1 FROM task_llm_profiles x
       WHERE x.task_id=t.id AND x.profile_id=$1
   )
	UNION ALL
	SELECT 'agent', a.id FROM agents a WHERE a.llm_profile_id=$1
	UNION ALL
	SELECT 'conversation', c.id FROM conversations c WHERE c.llm_profile_id=$1
) refs
ORDER BY ref_kind, ref_id`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var refs []profileReference
	for rows.Next() {
		var ref profileReference
		if err := rows.Scan(&ref.kind, &ref.id); err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, rows.Err()
}

// affectedProfileTasks lists the explicit failover-chain entries that point at
// the profile. The caller owns the transaction; rows are closed here.
func affectedProfileTasks(ctx context.Context, tx *sql.Tx, profileID int64) ([]affectedProfileTask, error) {
	rows, err := tx.QueryContext(ctx, `SELECT x.task_id, x.position, COALESCE(t.active_llm_profile_id=$1, false)
FROM task_llm_profiles x
JOIN tasks t ON t.id=x.task_id
WHERE x.profile_id=$1
ORDER BY x.task_id`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var affected []affectedProfileTask
	for rows.Next() {
		var task affectedProfileTask
		if err := rows.Scan(&task.id, &task.position, &task.wasActive); err != nil {
			return nil, err
		}
		affected = append(affected, task)
	}
	return affected, rows.Err()
}

func lockProfileReferenceRows(ctx context.Context, tx *sql.Tx, query string, profileID int64) (map[int64]struct{}, error) {
	rows, err := tx.QueryContext(ctx, query, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	locked := make(map[int64]struct{})
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		locked[id] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return locked, nil
}

// SetActiveProfile makes one profile the global default (single-default invariant).
func (d *DB) SetActiveProfile(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE llm_profiles SET is_default=false WHERE is_default`); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE llm_profiles SET is_default=true WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrLLMProfileNotFound
	}
	return tx.Commit()
}

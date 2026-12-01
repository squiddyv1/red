package server

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// Masking secrets in the HTTP API. A stored secret (proxy URL, MCP env value,
// custom-tool header/body) is never echoed back in clear: the response shows
// notify.MaskedPrefix instead, plus a *_set flag, and the same placeholder on
// write means "keep the stored value". An explicit value replaces it and ""
// clears it, so no UI action is needed to remove a mis-set secret.

// maskedSecret is what a response shows for a stored secret such as a proxy
// URL: the whole value is replaced by the placeholder, "" stays "".
func maskedSecret(v string) string {
	if v == "" {
		return ""
	}
	return notify.MaskedPrefix
}

// isMaskedSecret reports a placeholder sent back on write: keep the stored value.
func isMaskedSecret(v string) bool { return notify.IsMasked(strings.TrimSpace(v)) }

// keepIfMasked turns a placeholder in an optional field into nil (keep).
func keepIfMasked(v *string) *string {
	if v != nil && isMaskedSecret(*v) {
		return nil
	}
	return v
}

// maskMCPEnv replaces every non-empty env value (API keys, auth headers) with
// notify.MaskedPrefix so the API never returns it in clear.
func maskMCPEnv(raw json.RawMessage) json.RawMessage {
	var env map[string]any
	if json.Unmarshal(raw, &env) != nil || env == nil {
		return json.RawMessage(`{}`)
	}
	for k, v := range env {
		if v != "" {
			env[k] = notify.MaskedPrefix
		}
	}
	out, _ := json.Marshal(env)
	return out
}

// unmaskMCPEnv puts the stored value back for every env key sent as the mask,
// so a client echoing the list response never overwrites the stored secret.
// As in notify.PrepareConfigUpdate, a stored secret is only kept for the
// destination it was configured for: when transport, command, args or url
// change, every env value must be re-entered (or cleared) explicitly.
func unmaskMCPEnv(pg *db.DB, m *db.MCPServer) error {
	var env, storedEnv map[string]any
	if json.Unmarshal(m.Env, &env) != nil {
		return nil // not an object: SaveMCP stores or rejects it as before
	}
	all, err := pg.ListMCP()
	if err != nil {
		return err
	}
	var stored *db.MCPServer
	for _, cur := range all {
		if m.ID != 0 && cur.ID == m.ID {
			stored = cur
			_ = json.Unmarshal(cur.Env, &storedEnv)
		}
	}
	moved := stored != nil && (stored.Transport != m.Transport || stored.Command != m.Command ||
		stored.URL != m.URL || canonicalMCPArgs(stored.Args) != canonicalMCPArgs(m.Args))
	for k, v := range env {
		if s, ok := v.(string); ok && notify.IsMasked(s) {
			old, ok := storedEnv[k]
			if !ok {
				return fmt.Errorf("env %q: masked value but nothing stored to keep", k)
			}
			if moved {
				return fmt.Errorf("the MCP destination (transport, command, args or url) changed: re-enter the env values (%q is masked) or clear them; stored secrets are not sent to a new destination", k)
			}
			env[k] = old
		}
	}
	m.Env, err = json.Marshal(env)
	return err
}

// canonicalMCPArgs normalizes args JSON for comparison; empty means [] as in SaveMCP.
func canonicalMCPArgs(raw json.RawMessage) string {
	var v any
	if len(raw) == 0 || string(raw) == "null" {
		return "[]"
	}
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

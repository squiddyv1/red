// Helpers for the model-profile form (System → LLM).
//
// The "Custom OpenAI-compatible" option in the format selector is UI-only: it
// selects the existing `openai` wire format and shows the expected base-URL
// shape, so nothing about it is stored and no schema or wire change is needed.
// Because it is not stored, reopening a saved profile re-derives it from the
// saved format and base URL.

/** Value of the preset entry in the format selector. Never sent to the API. */
export const CUSTOM_OPENAI_PRESET = "openai-compatible";

/**
 * Base-URL shape shown as the placeholder for the preset. A shape only: no
 * vendor name, no baked-in host, and nothing prefilled into the value, so an
 * untouched field still saves as an empty base URL.
 */
export const CUSTOM_OPENAI_BASE_PLACEHOLDER = "https://<host>/v1";

/** Host the OpenAI SDK resolves against when a profile saves no base URL. */
const PUBLIC_OPENAI_HOST = "api.openai.com";

/**
 * Whether a base URL addresses something other than OpenAI's public endpoint.
 *
 * An empty value is not custom: it is the documented fallback to the public
 * endpoint. A non-empty value that does not parse as a URL counts as custom —
 * it is certainly not the public endpoint, and the form should show the
 * preset's hint rather than hide it behind a parse failure.
 */
export function isCustomOpenAIBaseURL(raw: string | null | undefined): boolean {
  const s = (raw ?? "").trim();
  if (s === "") return false;
  let host: string;
  try {
    host = new URL(s).hostname.toLowerCase();
  } catch {
    return true;
  }
  return host !== PUBLIC_OPENAI_HOST;
}

/**
 * Whether a saved profile should reopen with the preset selected: the `openai`
 * format pointed at a custom host. Any other format, and the public endpoint,
 * show their own format entry.
 */
export function isCustomOpenAIPreset(format: string | null | undefined, baseURL: string | null | undefined): boolean {
  return format === "openai" && isCustomOpenAIBaseURL(baseURL);
}

/**
 * Whether the preset is selected with no base URL. The preset exists to reach a
 * self-hosted endpoint; an empty base URL would silently fall back to OpenAI's
 * public endpoint, so the form refuses that save. The plain `openai` format
 * keeps the fallback and is not covered here.
 */
export function customOpenAIPresetNeedsBaseURL(presetSelected: boolean, baseURL: string | null | undefined): boolean {
  return presetSelected && (baseURL ?? "").trim() === "";
}

/**
 * Case-insensitive substring filter for the loaded model list, so a provider
 * prefix ("deepseek/") or a fragment ("flash") narrows a several-hundred-entry
 * list. An empty query returns the list unchanged.
 */
export function filterModels(models: readonly string[], query: string): string[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...models];
  return models.filter((m) => m.toLowerCase().includes(q));
}

import {
  CUSTOM_OPENAI_BASE_PLACEHOLDER,
  CUSTOM_OPENAI_PRESET,
  customOpenAIPresetNeedsBaseURL,
  filterModels,
  isCustomOpenAIBaseURL,
  isCustomOpenAIPreset,
} from "./llm-profile.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("the preset is UI-only and never masquerades as a wire format", () => {
  assert.equal(CUSTOM_OPENAI_PRESET, "openai-compatible");
  assert.ok(CUSTOM_OPENAI_PRESET !== "openai" && CUSTOM_OPENAI_PRESET !== "anthropic");
});

test("the placeholder shows a shape, not a vendor endpoint", () => {
  assert.equal(CUSTOM_OPENAI_BASE_PLACEHOLDER, "https://<host>/v1");
});

test("an empty base URL is the public OpenAI fallback, not a custom endpoint", () => {
  assert.equal(isCustomOpenAIBaseURL(""), false);
  assert.equal(isCustomOpenAIBaseURL("   "), false);
  assert.equal(isCustomOpenAIBaseURL(undefined), false);
  assert.equal(isCustomOpenAIBaseURL(null), false);
});

test("OpenAI's own host is not a custom endpoint", () => {
  assert.equal(isCustomOpenAIBaseURL("https://api.openai.com/v1"), false);
  assert.equal(isCustomOpenAIBaseURL("https://API.OpenAI.com/v1/"), false);
  assert.equal(isCustomOpenAIBaseURL("  https://api.openai.com/v1  "), false);
});

test("self-hosted, relayed or unparseable base URLs count as custom", () => {
  assert.equal(isCustomOpenAIBaseURL("https://gw.example/v1"), true);
  assert.equal(isCustomOpenAIBaseURL("http://127.0.0.1:11434/v1"), true);
  assert.equal(isCustomOpenAIBaseURL("https://api.deepseek.com"), true);
  assert.equal(isCustomOpenAIBaseURL("not a url"), true);
});

test("a saved openai profile on a custom host reopens as the preset", () => {
  assert.equal(isCustomOpenAIPreset("openai", "https://gw.example/v1"), true);
  assert.equal(isCustomOpenAIPreset("openai", ""), false);
  assert.equal(isCustomOpenAIPreset("openai", "https://api.openai.com/v1"), false);
  assert.equal(isCustomOpenAIPreset("openai-responses", "https://gw.example/v1"), false);
  assert.equal(isCustomOpenAIPreset("anthropic", "https://gw.example/v1"), false);
  assert.equal(isCustomOpenAIPreset("ollama", "http://127.0.0.1:11434/v1"), false);
  assert.equal(isCustomOpenAIPreset(undefined, undefined), false);
});

test("the preset refuses to save without a base URL", () => {
  assert.equal(customOpenAIPresetNeedsBaseURL(true, ""), true);
  assert.equal(customOpenAIPresetNeedsBaseURL(true, "   "), true);
  assert.equal(customOpenAIPresetNeedsBaseURL(true, undefined), true);
  assert.equal(customOpenAIPresetNeedsBaseURL(true, "https://gw.example/v1"), false);
  // The plain openai format keeps the public-endpoint fallback.
  assert.equal(customOpenAIPresetNeedsBaseURL(false, ""), false);
});

test("model search is a case-insensitive substring match", () => {
  const models = ["deepseek/deepseek-v4-flash", "openai/gpt-5", "anthropic/claude-opus-4-8"];
  assert.deepEqual(filterModels(models, ""), models);
  assert.deepEqual(filterModels(models, "   "), models);
  assert.deepEqual(filterModels(models, "DEEPSEEK"), ["deepseek/deepseek-v4-flash"]);
  assert.deepEqual(filterModels(models, "flash"), ["deepseek/deepseek-v4-flash"]);
  assert.deepEqual(filterModels(models, "  gpt "), ["openai/gpt-5"]);
  assert.deepEqual(filterModels(models, "no-such-model"), []);
});

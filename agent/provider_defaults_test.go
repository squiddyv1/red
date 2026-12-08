package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestFromEnvAndConfigFromAgreeOnDefaults pins the provider-default table: the
// environment path and the UI/profile path must resolve the same format, model
// and base URL for every provider, for both an empty and an explicit model.
func TestFromEnvAndConfigFromAgreeOnDefaults(t *testing.T) {
	const (
		anthropicKey = "sk-ant"
		openaiKey    = "sk-oai"
	)

	for _, tc := range []struct {
		provider    string
		apiKey      string
		wantFormat  llm.Format
		wantDefault string
	}{
		{"anthropic", anthropicKey, llm.FormatAnthropic, "claude-opus-4-8"},
		{"openai", openaiKey, llm.FormatOpenAI, "gpt-4o"},
		{"openai-responses", openaiKey, llm.FormatOpenAIResponses, "gpt-6.2-sol"},
		{"ollama", "", FormatOllama, "llama3.2"},
	} {
		for _, explicitModel := range []string{"", "explicit-model"} {
			name := tc.provider + "/" + map[bool]string{true: "explicit-model", false: "default-model"}[explicitModel != ""]
			t.Run(name, func(t *testing.T) {
				t.Setenv("ANTHROPIC_API_KEY", anthropicKey)
				t.Setenv("OPENAI_API_KEY", openaiKey)
				t.Setenv("ARTEX_LLM_PROVIDER", tc.provider)
				t.Setenv("ARTEX_LLM_MODEL", explicitModel)
				t.Setenv("ARTEX_LLM_BASE_URL", "")
				t.Setenv("ARTEX_LLM_PROXY", "")
				t.Setenv("ARTEX_LLM_STREAM", "")

				envCfg, ok := FromEnv()
				if !ok {
					t.Fatalf("FromEnv returned ok=false for %q", tc.provider)
				}
				uiCfg := ConfigFrom(tc.provider, explicitModel, "", tc.apiKey, "")

				if envCfg != uiCfg {
					t.Fatalf("FromEnv/ConfigFrom disagree:\n env: %#v\n  ui: %#v", envCfg, uiCfg)
				}
				if envCfg.Format != tc.wantFormat {
					t.Fatalf("format = %v, want %v", envCfg.Format, tc.wantFormat)
				}
				wantModel := tc.wantDefault
				if explicitModel != "" {
					wantModel = explicitModel
				}
				if envCfg.Model != wantModel {
					t.Fatalf("model = %q, want %q", envCfg.Model, wantModel)
				}
			})
		}
	}
}

// TestFromEnvKeepsEndpointSuffixWhileConfigFromStripsIt pins the one deliberate
// difference between the two entry points: env values are taken literally, while
// UI input tolerates a pasted full endpoint URL.
func TestFromEnvKeepsEndpointSuffixWhileConfigFromStripsIt(t *testing.T) {
	for _, tc := range []struct{ provider, suffix string }{
		{"anthropic", "/v1/messages"},
		{"openai", "/chat/completions"},
		{"openai-responses", "/responses"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			full := "https://llm.example.test" + tc.suffix
			t.Setenv("ANTHROPIC_API_KEY", "sk-ant")
			t.Setenv("OPENAI_API_KEY", "sk-oai")
			t.Setenv("ARTEX_LLM_PROVIDER", tc.provider)
			t.Setenv("ARTEX_LLM_MODEL", "")
			t.Setenv("ARTEX_LLM_BASE_URL", full)

			envCfg, ok := FromEnv()
			if !ok {
				t.Fatalf("FromEnv returned ok=false for %q", tc.provider)
			}
			if envCfg.BaseURL != full {
				t.Fatalf("FromEnv BaseURL = %q, want the literal %q", envCfg.BaseURL, full)
			}
			uiCfg := ConfigFrom(tc.provider, "", full, "key", "")
			if uiCfg.BaseURL != "https://llm.example.test" {
				t.Fatalf("ConfigFrom BaseURL = %q, want the suffix stripped", uiCfg.BaseURL)
			}
		})
	}
}

// TestConfigFromCustomOpenAIBaseURL pins the base-URL handling the "Custom
// OpenAI-compatible" profile preset in the web UI relies on: a self-hosted or
// relayed endpoint is configured through the plain openai format, so ConfigFrom
// must keep a custom host and tolerate the shapes users paste from provider
// docs — a trailing slash or a full /chat/completions endpoint. The preset only
// prefills the form's placeholder, so a regression here would make every profile
// created through it point at a dead URL.
func TestConfigFromCustomOpenAIBaseURL(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"bare /v1 base", "https://gw.example/v1", "https://gw.example/v1"},
		{"trailing slash", "https://gw.example/v1/", "https://gw.example/v1"},
		{"full endpoint pasted", "https://gw.example/v1/chat/completions", "https://gw.example/v1"},
		{"full endpoint with trailing slash", "https://gw.example/v1/chat/completions/", "https://gw.example/v1"},
		{"surrounding whitespace", "  https://gw.example/v1  ", "https://gw.example/v1"},
		{"path-prefixed gateway", "https://gw.example/llm/openai/v1", "https://gw.example/llm/openai/v1"},
		{"host and port", "http://127.0.0.1:4000/v1", "http://127.0.0.1:4000/v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ConfigFrom("openai", "custom-model-name", tc.in, "sk-x", "")
			if c.Format != llm.FormatOpenAI {
				t.Fatalf("format=%v, want FormatOpenAI", c.Format)
			}
			if c.BaseURL != tc.want {
				t.Fatalf("base_url=%q, want %q", c.BaseURL, tc.want)
			}
			if c.Model != "custom-model-name" {
				t.Fatalf("model=%q, want the custom model preserved", c.Model)
			}
			if c.Provider() != "openai" {
				t.Fatalf("Provider()=%q, want openai", c.Provider())
			}
			if _, err := c.NewProvider(); err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
		})
	}
}

// TestConfigFromOpenAIEmptyBaseURLKeepsPublicDefault pins the documented
// fallback the preset must leave alone: an openai profile saved without a base
// URL resolves against the SDK's public endpoint. The preset fills a placeholder
// only and never writes a value; the form refuses to save the preset empty.
func TestConfigFromOpenAIEmptyBaseURLKeepsPublicDefault(t *testing.T) {
	c := ConfigFrom("openai", "custom-model-name", "", "sk-x", "")
	if c.BaseURL != "" {
		t.Fatalf("base_url=%q, want empty so the SDK default applies", c.BaseURL)
	}
	if c.Provider() != "openai" {
		t.Fatalf("Provider()=%q, want openai", c.Provider())
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
}

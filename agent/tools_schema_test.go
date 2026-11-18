package agent

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestBuiltinToolSchemasAreValid guards the JSON-Schema contract every built-in
// tool hands to the model: every entry in "required" must name a property the
// schema actually declares. A stray required name makes the provider reject every
// call before the handler runs (the live failure: list_task_credentials passed
// obj(props, "") so the schema required a property literally named "", and each
// call failed with `invalid tool input: missing required property ""`).
func TestBuiltinToolSchemasAreValid(t *testing.T) {
	var all []actool.CoreTool
	for _, tools := range builtinToolsByAgent() {
		all = append(all, tools...)
	}
	if len(all) == 0 {
		t.Fatal("no built-in tools to check")
	}
	for _, tool := range all {
		schema := tool.InputSchema()
		props, _ := schema["properties"].(map[string]any)
		required, _ := schema["required"].([]string)
		for _, name := range required {
			if name == "" {
				t.Errorf("%s: required contains an empty property name (schema %#v)", tool.Name(), schema)
				continue
			}
			if _, ok := props[name]; !ok {
				t.Errorf("%s: required names %q but properties has no such key", tool.Name(), name)
			}
		}
	}
}

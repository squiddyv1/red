package intercept

import "encoding/json"

// executeExtraTool is norma's dispatcher for deferred custom tools and MCP
// tools. The PreToolUse hook and the rules see the wrapper, never the tool it
// actually runs.
const executeExtraTool = "ExecuteExtraTool"

// UnwrapExtraTool returns the tool an ExecuteExtraTool call runs and that
// tool's input. ok is false when toolName is not the wrapper, or when the
// wrapper input declares no inner tool (the wrapper then runs nothing).
func UnwrapExtraTool(toolName string, input []byte) (inner string, innerInput []byte, ok bool) {
	if toolName != executeExtraTool {
		return toolName, input, false
	}
	var in struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if json.Unmarshal(input, &in) != nil || in.ToolName == "" || in.ToolName == executeExtraTool {
		return toolName, input, false
	}
	return in.ToolName, in.Params, true
}

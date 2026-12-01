package intercept

import "testing"

// UnwrapExtraTool reports the tool an ExecuteExtraTool dispatch runs. Anything
// else, an empty inner name, or a nested wrapper is not unwrapped.
func TestUnwrapExtraTool(t *testing.T) {
	inner, input, ok := UnwrapExtraTool("ExecuteExtraTool", []byte(`{"tool_name":"probe_deferred","params":{"target":"203.0.113.7"}}`))
	if !ok || inner != "probe_deferred" || string(input) != `{"target":"203.0.113.7"}` {
		t.Fatalf("unwrap = %q %s %v", inner, input, ok)
	}
	for _, tc := range []struct{ name, input string }{
		{"Bash", `{"command":"ls"}`},                                       // not the wrapper
		{"ExecuteExtraTool", `not json`},                                   // unparseable
		{"ExecuteExtraTool", `{}`},                                         // no inner tool
		{"ExecuteExtraTool", `{"tool_name":"ExecuteExtraTool"}`},           // nested wrapper
		{"ExecuteExtraTool", `{"tool_name":"x","params":"not-an-object"}`}, // params kept as-is
	} {
		inner, input, ok := UnwrapExtraTool(tc.name, []byte(tc.input))
		if tc.input == `{"tool_name":"x","params":"not-an-object"}` {
			if !ok || inner != "x" || string(input) != `"not-an-object"` {
				t.Errorf("%s %s: unwrap = %q %s %v", tc.name, tc.input, inner, input, ok)
			}
			continue
		}
		if ok || inner != tc.name || string(input) != tc.input {
			t.Errorf("%s %s: unwrap = %q %s %v, want no unwrap", tc.name, tc.input, inner, input, ok)
		}
	}
}

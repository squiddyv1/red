package agent

import (
	"os"
	"testing"
)

func TestUntrustedBoundaryEnabled(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want bool
	}{
		{"", true},
		{"0", false},
		{"false", false},
		{"off", false},
		{"no", false},
		{" FALSE ", false},
		{"Off", false},
		{"NO", false},
		{"1", true},
		{"true", true},
		{"on", true},
		{"yes", true},
		{" TRUE ", true},
		{"anything", true},
	} {
		t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", tc.env)
		if got := untrustedBoundaryEnabled(); got != tc.want {
			t.Errorf("ARTEX_UNTRUSTED_BOUNDARY=%q: got %v, want %v", tc.env, got, tc.want)
		}
	}
}

func TestUntrustedBoundaryEnabledWhenUnset(t *testing.T) {
	t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", "0") // registers restoration of the original value
	os.Unsetenv("ARTEX_UNTRUSTED_BOUNDARY")
	if !untrustedBoundaryEnabled() {
		t.Fatal("ARTEX_UNTRUSTED_BOUNDARY unset: got false, want true")
	}
}

// Every session Options literal is built from one shared baseOptions, so the
// boundary reaches the worker, planner, chat agent and main agent at once.
// Structural, not behavioural: those run methods need a database and a provider.
func TestUntrustedBoundaryWiredInBaseOptions(t *testing.T) {
	t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", "")
	if !(agentEnv{}).baseOptions(runInput{}).UntrustedOutputBoundary {
		t.Fatal("baseOptions did not enable the untrusted-output boundary by default")
	}
	t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", "off")
	if (agentEnv{}).baseOptions(runInput{}).UntrustedOutputBoundary {
		t.Fatal("baseOptions ignored the ARTEX_UNTRUSTED_BOUNDARY opt-out")
	}
}

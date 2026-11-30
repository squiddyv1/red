package db

import (
	"errors"
	"testing"
)

// TestSetAgentSettersRoundTrip pins every SetAgent* setter's observable behavior:
// which column(s) change, how the value is normalized, and what an unknown key
// does (a silent no-op). It exists so collapsing the setters onto one helper
// cannot quietly change any of those three things.
func TestSetAgentSettersRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	const key = "t_setagent"
	d.Exec(`DELETE FROM agents WHERE key=$1 AND builtin=false`, key)
	if _, err := d.CreateAgent(key, "setagent test", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAgent(key) })

	load := func(t *testing.T) *Agent {
		t.Helper()
		a, err := d.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("GetAgentByKey(%q): agent=%v err=%v", key, a, err)
		}
		return a
	}

	pid, err := d.SaveProfile(&LLMProfile{Name: "t_setagent_profile", Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })

	if err := d.SetAgentMaxTurns(key, 7); err != nil {
		t.Fatal(err)
	}
	if got := load(t).MaxTurns; got != 7 {
		t.Fatalf("max_turns=%d, want 7", got)
	}
	// Negative values are clamped to 0 ("unlimited").
	if err := d.SetAgentMaxTurns(key, -3); err != nil {
		t.Fatal(err)
	}
	if got := load(t).MaxTurns; got != 0 {
		t.Fatalf("max_turns after negative=%d, want 0", got)
	}

	if err := d.SetAgentRunSeconds(key, 1234); err != nil {
		t.Fatal(err)
	}
	if got := load(t).RunSecs; got != 1234 {
		t.Fatalf("run_seconds=%d, want 1234", got)
	}
	if err := d.SetAgentRunSeconds(key, -5); err != nil {
		t.Fatal(err)
	}
	if got := load(t).RunSecs; got != 0 {
		t.Fatalf("run_seconds after negative=%d, want 0", got)
	}

	if err := d.SetAgentWebSearch(key, true); err != nil {
		t.Fatal(err)
	}
	if got := load(t).WebSearch; !got {
		t.Fatal("web_search=false, want true")
	}
	if err := d.SetAgentWebSearch(key, false); err != nil {
		t.Fatal(err)
	}
	if got := load(t).WebSearch; got {
		t.Fatal("web_search=true, want false")
	}

	if err := d.SetAgentInteractiveShell(key, true); err != nil {
		t.Fatal(err)
	}
	if got := load(t).InteractiveShell; !got {
		t.Fatal("interactive_shell=false, want true")
	}

	if err := d.SetAgentWrapupPrompt(key, "wrap up"); err != nil {
		t.Fatal(err)
	}
	if got := load(t).WrapupPrompt; got != "wrap up" {
		t.Fatalf("wrapup_prompt=%q, want %q", got, "wrap up")
	}
	if err := d.SetAgentWrapupPrompt(key, ""); err != nil {
		t.Fatal(err)
	}
	if got := load(t).WrapupPrompt; got != "" {
		t.Fatalf("wrapup_prompt=%q, want empty", got)
	}

	if err := d.SetAgentWrapupMaxTurns(key, 3); err != nil {
		t.Fatal(err)
	}
	if got := load(t).WrapupMaxTurns; got != 3 {
		t.Fatalf("wrapup_max_turns=%d, want 3", got)
	}

	if err := d.SetAgentTaskTimeoutWrapup(key, "timeout wrap", 4); err != nil {
		t.Fatal(err)
	}
	a := load(t)
	if a.TaskTimeoutWrapupPrompt != "timeout wrap" || a.TaskTimeoutWrapupMaxTurns != 4 {
		t.Fatalf("task timeout wrapup = (%q, %d), want (%q, 4)",
			a.TaskTimeoutWrapupPrompt, a.TaskTimeoutWrapupMaxTurns, "timeout wrap")
	}

	if err := d.SetAgentTriggerBehavior(key, "parallel", "none", 2); err != nil {
		t.Fatal(err)
	}
	a = load(t)
	if a.TriggerRunMode != "parallel" || a.TriggerMergeMode != "none" || a.TriggerMaxParallel != 2 {
		t.Fatalf("trigger behavior = (%q, %q, %d), want (parallel, none, 2)",
			a.TriggerRunMode, a.TriggerMergeMode, a.TriggerMaxParallel)
	}
	// Invalid enums fall back to the scheduling defaults; a negative cap becomes 0.
	if err := d.SetAgentTriggerBehavior(key, "bogus", "bogus", -1); err != nil {
		t.Fatal(err)
	}
	a = load(t)
	if a.TriggerRunMode != "serial" || a.TriggerMergeMode != "by_task" || a.TriggerMaxParallel != 0 {
		t.Fatalf("trigger fallback = (%q, %q, %d), want (serial, by_task, 0)",
			a.TriggerRunMode, a.TriggerMergeMode, a.TriggerMaxParallel)
	}

	if err := d.SetAgentLLMProfile(key, &pid); err != nil {
		t.Fatal(err)
	}
	a = load(t)
	if a.LLMProfileID == nil || *a.LLMProfileID != pid {
		t.Fatalf("llm_profile_id=%v, want %d", a.LLMProfileID, pid)
	}
	// A profile id that does not exist is rejected and leaves the binding alone.
	missing := int64(-1)
	if err := d.SetAgentLLMProfile(key, &missing); !errors.Is(err, ErrLLMProfileNotFound) {
		t.Fatalf("unknown profile error=%v, want %v", err, ErrLLMProfileNotFound)
	}
	if a = load(t); a.LLMProfileID == nil || *a.LLMProfileID != pid {
		t.Fatalf("binding changed after rejected profile: %v", a.LLMProfileID)
	}
	if err := d.SetAgentLLMProfile(key, nil); err != nil {
		t.Fatal(err)
	}
	if a = load(t); a.LLMProfileID != nil {
		t.Fatalf("llm_profile_id=%v after clear, want nil", a.LLMProfileID)
	}

	// An unknown key is a no-op for every setter: nil error, no row created.
	// (The UPDATE matches zero rows; SetAgentLLMProfile short-circuits its tx.)
	const absent = "t_setagent_absent"
	d.Exec(`DELETE FROM agents WHERE key=$1`, absent)
	noops := []struct {
		name string
		err  error
	}{
		{"SetAgentMaxTurns", d.SetAgentMaxTurns(absent, 5)},
		{"SetAgentRunSeconds", d.SetAgentRunSeconds(absent, 60)},
		{"SetAgentWebSearch", d.SetAgentWebSearch(absent, true)},
		{"SetAgentInteractiveShell", d.SetAgentInteractiveShell(absent, true)},
		{"SetAgentWrapupPrompt", d.SetAgentWrapupPrompt(absent, "p")},
		{"SetAgentWrapupMaxTurns", d.SetAgentWrapupMaxTurns(absent, 2)},
		{"SetAgentTaskTimeoutWrapup", d.SetAgentTaskTimeoutWrapup(absent, "p", 2)},
		{"SetAgentTriggerBehavior", d.SetAgentTriggerBehavior(absent, "serial", "all", 1)},
		{"SetAgentLLMProfile", d.SetAgentLLMProfile(absent, &pid)},
	}
	for _, n := range noops {
		if n.err != nil {
			t.Errorf("%s on unknown key: err=%v, want nil", n.name, n.err)
		}
	}
	if a, err := d.GetAgentByKey(absent); err != nil || a != nil {
		t.Fatalf("unknown key row: agent=%v err=%v, want nil,nil", a, err)
	}
}

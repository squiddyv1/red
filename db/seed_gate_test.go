package db

import (
	"errors"
	"testing"
)

// TestSeedGatesSkipOnSettingReadError pins the seed gates' error policy: a
// failed GetSetting must never be read as "not seeded". On a transient read
// error the gate skips for this startup, so a user's interactive_shell=false
// and a built-in rule the user deleted are not resurrected on restart.
func TestSeedGatesSkipOnSettingReadError(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered first, so it runs last (LIFO): the tear-down below still has a
	// live connection.
	t.Cleanup(func() { d.Close() })

	const ruleName = "[built-in] Delete-style endpoint paths"

	var shellBefore bool
	if err := d.QueryRow(`SELECT interactive_shell FROM agents WHERE key='planner'`).Scan(&shellBefore); err != nil {
		t.Fatalf("read planner interactive_shell: %v", err)
	}
	t.Cleanup(func() {
		seedSetting = func(d *DB, key string) (string, bool, error) { return d.GetSetting(key) }
		if _, err := d.Exec(`DELETE FROM settings WHERE key IN ('interactive_shell_default_v1','intercept_default_rules_v3')`); err != nil {
			t.Errorf("cleanup settings: %v", err)
			return
		}
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=$1 WHERE key='planner'`, shellBefore); err != nil {
			t.Errorf("cleanup planner: %v", err)
		}
		if err := d.seedDefaultInterceptRulesV3(); err != nil {
			t.Errorf("cleanup v3 rule: %v", err)
		}
	})

	// Simulate the user's state after the first startup: the seed flags exist,
	// planner's shell was deliberately switched off, and one built-in rule was
	// deleted.
	if _, err := d.Exec(`UPDATE agents SET interactive_shell=false WHERE key='planner'`); err != nil {
		t.Fatalf("disable planner shell: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, ruleName); err != nil {
		t.Fatalf("delete built-in rule: %v", err)
	}
	if err := d.SetSetting("interactive_shell_default_v1", "true"); err != nil {
		t.Fatalf("set interactive_shell flag: %v", err)
	}
	if err := d.SetSetting("intercept_default_rules_v3", "done"); err != nil {
		t.Fatalf("set v3 flag: %v", err)
	}

	seedSetting = func(*DB, string) (string, bool, error) {
		return "", false, errors.New("transient settings read failure")
	}

	if err := d.seedBuiltins(); err != nil {
		t.Fatalf("seedBuiltins with unreadable settings = %v, want the gates to skip", err)
	}

	var shellAfter bool
	if err := d.QueryRow(`SELECT interactive_shell FROM agents WHERE key='planner'`).Scan(&shellAfter); err != nil {
		t.Fatalf("read planner interactive_shell: %v", err)
	}
	if shellAfter {
		t.Fatal("interactive_shell seed re-ran after a GetSetting error and overwrote the user's false")
	}

	var rules int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, ruleName).Scan(&rules); err != nil {
		t.Fatalf("count built-in rule: %v", err)
	}
	if rules != 0 {
		t.Fatalf("intercept seed re-inserted %d deleted built-in rule(s) after a GetSetting error", rules)
	}
}

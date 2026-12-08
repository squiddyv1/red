package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The constraint block must bind a deny to the actual destination, not to a
// URL's spelling or the tool used, and must treat a bare allow entry naming a
// target as a whitelist.
func TestConstraintBlockStatesRouteEquivalence(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("Constraint fixture", "Check the authorized endpoint", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := d.Exploration(task.ExplorationID)
	for _, c := range []db.Constraint{
		{Kind: "allow", Text: "10.0.0.0/24"},
		{Kind: "deny", Text: "Do not issue DELETE requests."},
	} {
		if _, err := ts.AddConstraint(c.Kind, c.Text, "human"); err != nil {
			t.Fatal(err)
		}
	}
	block := constraintBlock(ts)
	for _, want := range []string{
		"A known alias/CNAME, origin IP, Host/SNI override, redirect, proxy/SSRF route, alternative port, tool, or entry point that reaches a denied target",
		"Any allow entry naming a target, host, domain, URL, IP address, CIDR, or port is itself a binding target-scope boundary",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("constraint block missing %q:\n%s", want, block)
		}
	}
}

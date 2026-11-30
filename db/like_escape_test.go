package db

import (
	"fmt"
	"testing"
	"time"
)

// TestLikeSearchEscapesUserWildcards is the regression guard for ticket 23:
// user search text must match literally, so a typed % or _ is not a wildcard.
// One representative search per store type is exercised, plus a trailing
// backslash, which is an invalid LIKE escape if the pattern is not escaped.
func TestLikeSearchEscapesUserWildcards(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())

	t.Run("asset_dsl", func(t *testing.T) {
		assets := d.Assets()
		// URL keeps the endpoint unique; the page_title holds the search text.
		insert := func(title string) int64 {
			t.Helper()
			var id int64
			if err := d.QueryRow(`INSERT INTO assets(type,url,method,page_title,last_seen)
VALUES('endpoint',$1,'GET',$2,now()) RETURNING id`,
				fmt.Sprintf("https://like-%s-%d.example/", stamp, time.Now().UnixNano()), title).Scan(&id); err != nil {
				t.Fatalf("insert asset: %v", err)
			}
			return id
		}
		prefix := "asset" + stamp
		literal := insert(prefix + "%_needle")
		other := insert(prefix + "YZneedle")
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, []int64{literal, other})
		})

		assertOnly := func(label, dsl string, want int64) {
			t.Helper()
			got, err := assets.QueryDSL(dsl, "", 0, 50, 0)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			if len(got) != 1 || got[0].ID != want {
				t.Fatalf("%s: got %d rows, want only asset %d", label, len(got), want)
			}
		}
		// The DSL wraps values in %...%; the literal % and _ must not widen it.
		assertOnly("string field wildcards", `page_title="`+prefix+`%_"`, literal)
		// A bare token searches the full-text columns through the same builder.
		assertOnly("bare token wildcards", prefix+"%_", literal)

		// A trailing backslash must never surface as a PostgreSQL 22025 pattern error.
		if _, err := assets.QueryDSL(`page_title="`+prefix+`\"`, "", 0, 50, 0); err != nil {
			t.Fatalf("trailing backslash: %v", err)
		}

		// Array fields take their own builder branch.
		techPrefix := "tech" + stamp
		setTech := func(id int64, tech string) {
			t.Helper()
			if _, err := d.Exec(`UPDATE assets SET technologies=ARRAY[$2] WHERE id=$1`, id, tech); err != nil {
				t.Fatalf("set technology: %v", err)
			}
		}
		setTech(literal, techPrefix+"%_tag")
		setTech(other, techPrefix+"YZtag")
		got, err := assets.QueryDSL(`technology="`+techPrefix+`%_"`, "", 0, 50, 0)
		if err != nil {
			t.Fatalf("array field wildcards: %v", err)
		}
		if len(got) != 1 || got[0].ID != literal {
			t.Fatalf("array field wildcards: got %d rows, want only asset %d", len(got), literal)
		}
	})

	t.Run("command_search", func(t *testing.T) {
		task, err := d.CreateTask("like-escape commands "+stamp, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		es := d.Exploration(task.ExplorationID)
		prefix := "cmd" + stamp
		for i, detail := range []string{prefix + "%_needle", prefix + "YZneedle"} {
			if _, err := es.AppendActivity(Activity{
				Kind: "tool_use", Worker: "worker", Tool: "Bash",
				ToolUseID: fmt.Sprintf("%s-%d", prefix, i), Detail: detail,
			}); err != nil {
				t.Fatalf("append activity: %v", err)
			}
		}
		records, total, err := d.ListCommands(&task.ExplorationID, prefix+"%_", 0, 50)
		if err != nil {
			t.Fatalf("ListCommands: %v", err)
		}
		if total != 1 || len(records) != 1 || records[0].Command != prefix+"%_needle" {
			t.Fatalf("wildcards must be literal: total=%d records=%+v", total, records)
		}
		if _, _, err := d.ListCommands(&task.ExplorationID, prefix+`\`, 0, 50); err != nil {
			t.Fatalf("trailing backslash: %v", err)
		}
	})

	t.Run("exploration_nodes", func(t *testing.T) {
		expID, err := d.CreateExploration("like-escape", "nodes "+stamp)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
			// CreateExploration also creates a task.
			_, _ = d.Exec(`DELETE FROM tasks WHERE exploration_id=$1`, expID)
		})
		es := d.Exploration(expID)
		prefix := "node" + stamp
		literal, err := es.AddNode("fact", map[string]any{"summary": prefix + "%_needle"}, 1, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := es.AddNode("fact", map[string]any{"summary": prefix + "YZneedle"}, 1, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}

		// NodesPage (payload::text / origin search).
		nodes, total, err := es.NodesPage(NodeFilter{Query: prefix + "%_"}, 1, 50)
		if err != nil {
			t.Fatalf("NodesPage: %v", err)
		}
		if total != 1 || len(nodes) != 1 || nodes[0].ID != literal {
			t.Fatalf("NodesPage wildcards must be literal: total=%d nodes=%+v", total, nodes)
		}
		// listByKindPageFiltered / countByKindFiltered (summary search).
		pageNodes, _, pageTotal, err := es.ListByKindPageWithSources("fact", 0, 50, prefix+"%_")
		if err != nil {
			t.Fatalf("ListByKindPageWithSources: %v", err)
		}
		if pageTotal != 1 || len(pageNodes) != 1 || pageNodes[0].ID != literal {
			t.Fatalf("filtered kind page wildcards must be literal: total=%d nodes=%+v", pageTotal, pageNodes)
		}
		if _, total, err := es.NodesPage(NodeFilter{Query: prefix + `\`}, 1, 50); err != nil {
			t.Fatalf("trailing backslash: %v", err)
		} else if total != 0 {
			t.Fatalf("trailing backslash: total=%d, want 0", total)
		}
	})

	t.Run("exploration_activity", func(t *testing.T) {
		expID, err := d.CreateExploration("like-escape", "activity "+stamp)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
			_, _ = d.Exec(`DELETE FROM tasks WHERE exploration_id=$1`, expID)
		})
		es := d.Exploration(expID)
		nodeID, err := es.AddNode("fact", map[string]any{"summary": "activity holder"}, 1, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		prefix := "act" + stamp
		for _, summary := range []string{prefix + "%_needle", prefix + "YZneedle"} {
			if _, err := es.AppendActivity(Activity{
				NodeID: &nodeID, Kind: "action", Worker: "worker", Summary: summary,
			}); err != nil {
				t.Fatalf("append activity: %v", err)
			}
		}
		hits, err := es.ActivityTraceSearch(&nodeID, prefix+"%_", 100)
		if err != nil {
			t.Fatalf("ActivityTraceSearch: %v", err)
		}
		if len(hits) != 1 || hits[0].Summary != prefix+"%_needle" {
			t.Fatalf("wildcards must be literal: hits=%+v", hits)
		}
		if _, err := es.ActivityTraceSearch(&nodeID, prefix+`\`, 100); err != nil {
			t.Fatalf("trailing backslash: %v", err)
		}
	})

	t.Run("task_archives", func(t *testing.T) {
		prefix := "arch" + stamp
		insert := func(name, description string) (int64, int64) {
			t.Helper()
			task, err := d.CreateTask("like-escape archive "+stamp, "goal", nil, 0, 0)
			if err != nil {
				t.Fatalf("create task: %v", err)
			}
			if _, err := d.Exec(`INSERT INTO task_archives(task_id,task_name,task_description,state,archived_at)
VALUES($1,$2,$3,'ready',now())`, task.ID, name, description); err != nil {
				t.Fatalf("insert archive: %v", err)
			}
			return task.ID, task.ExplorationID
		}
		taskA, expA := insert(prefix+"%_needle", "")
		taskB, expB := insert(prefix+"YZneedle", "")
		t.Cleanup(func() {
			for _, taskID := range []int64{taskA, taskB} {
				_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
				_ = d.DeleteTask(taskID)
			}
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=ANY($1::bigint[])`, []int64{expA, expB})
		})

		page, err := d.ListTaskArchives(prefix+"%_", "", 1, 50)
		if err != nil {
			t.Fatalf("ListTaskArchives: %v", err)
		}
		if page.Total != 1 || len(page.Items) != 1 || page.Items[0].TaskID != taskA {
			t.Fatalf("wildcards must be literal: total=%d items=%+v", page.Total, page.Items)
		}
		if _, err := d.ListTaskArchives(prefix+`\`, "", 1, 50); err != nil {
			t.Fatalf("trailing backslash: %v", err)
		}
	})
}

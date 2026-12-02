package db

import (
	"fmt"
	"testing"
	"time"
)

// The lanes the run-budget ledger meters are counted back after a restart; chat
// rows for the same task are not, or a restart would tighten the cap.
func TestTaskLLMSpendCountsJudgeNotChat(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	taskID := fmt.Sprintf("spend-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	})
	insert := func(worker string, in, out int) {
		t.Helper()
		if err := d.InsertLLMUsage(&LLMUsage{
			TaskID: taskID, Worker: worker, InputTokens: in, OutputTokens: out, Status: "ok",
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert("judge", 30, 10)
	insert("planner", 20, 5)
	insert("worker", 10, 5)
	insert("compactor", 10, 0)
	insert("main", 1000, 1000)
	insert("goals", 1000, 1000)

	tokens, turns, err := d.TaskLLMSpend(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if tokens != 90 || turns != 4 {
		t.Fatalf("tokens=%d turns=%d, want the 4 metered-lane rows (90 tokens, 4 turns)", tokens, turns)
	}
	if tokens, turns, err := d.TaskLLMSpend(""); err != nil || tokens != 0 || turns != 0 {
		t.Fatalf("empty task id = (%d,%d,%v), want zeroes", tokens, turns, err)
	}
}

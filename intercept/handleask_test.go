package intercept

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func openInterceptTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is required for intercept DB tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

// A decision committed while HandleAsk is blocked must win over the
// cancellation, exactly as it wins over the timeout policy. The hook replaces
// the only nondeterministic step (knowing when the pending row is registered)
// with a channel; no sleeps are involved.
func TestHandleAskCancelHonorsConcurrentApproval(t *testing.T) {
	pg := openInterceptTestDB(t)

	cases := []struct {
		name string
		dec  Decision
	}{
		{"no timeout", Decision{Action: "ask", Message: "approval required"}},
		{"timeout configured", Decision{
			Action: "ask", Message: "approval required",
			TimeoutEnabled: true, TimeoutSeconds: 60, TimeoutAction: "deny",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ic := New(pg)
			registered := make(chan int64, 1)
			ic.afterPendingRegistered = func(id int64) { registered <- id }

			input := []byte(`{"command":"id"}`)
			// An exact trace makes this the correlation the guard normally sees,
			// so a granted approval is recorded as awaiting_result and a later
			// CompleteIntercept would be able to overwrite it.
			traceCtx, tr := WithTrace(context.Background(), "operator", nil)
			tr.Start("call-1", "Bash", input)
			ctx, cancel := context.WithCancel(WithCall(traceCtx, "Bash", input))
			defer cancel()
			done := make(chan bool, 1)
			go func() {
				done <- ic.HandleAsk(ctx, 0, tc.dec, "Bash", input)
			}()

			var id int64
			select {
			case id = <-registered:
			case <-time.After(10 * time.Second):
				t.Fatal("HandleAsk never registered the pending approval")
			}
			t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })

			// Commit the approval before the cancellation becomes visible. This is
			// the same row state the timeout path re-reads when its own resolve
			// loses the race.
			resolved, err := pg.ResolveIntercept(id, "allowed", "allow", "user approved execution")
			if err != nil || !resolved {
				t.Fatalf("commit concurrent approval: resolved=%v err=%v", resolved, err)
			}
			cancel()

			select {
			case allowed := <-done:
				if !allowed {
					t.Error("HandleAsk returned deny; the approval that raced the cancellation was lost")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("HandleAsk did not return after cancellation")
			}

			detail, err := pg.GetInterceptDetail(id)
			if err != nil || detail == nil {
				t.Fatalf("read approval detail: detail=%v err=%v", detail, err)
			}
			if detail.Status != "allowed" || detail.Audit == nil || detail.Audit.EffectiveAction != "allow" {
				t.Errorf("stored approval = status %q audit %+v, want allowed/allow", detail.Status, detail.Audit)
				return
			}
			if detail.Audit.ExecutionStatus != "awaiting_result" {
				t.Errorf("execution_status = %q, want awaiting_result: cancellation overwrote a granted approval", detail.Audit.ExecutionStatus)
			}
			if detail.Audit.Output != "" {
				t.Errorf("output = %q, want empty: cancellation recorded a cancelled execution for a granted approval", detail.Audit.Output)
			}
		})
	}
}

// Without a racing decision the cancel path keeps its existing behavior.
func TestHandleAskCancelWithoutDecisionDenies(t *testing.T) {
	pg := openInterceptTestDB(t)

	ic := New(pg)
	registered := make(chan int64, 1)
	ic.afterPendingRegistered = func(id int64) { registered <- id }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		done <- ic.HandleAsk(ctx, 0, Decision{Action: "ask", Message: "approval required"}, "Bash", []byte(`{"command":"id"}`))
	}()

	var id int64
	select {
	case id = <-registered:
	case <-time.After(10 * time.Second):
		t.Fatal("HandleAsk never registered the pending approval")
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })

	cancel()

	select {
	case allowed := <-done:
		if allowed {
			t.Fatal("cancelled approval without a decision returned allow")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("HandleAsk did not return after cancellation")
	}

	detail, err := pg.GetInterceptDetail(id)
	if err != nil || detail == nil {
		t.Fatalf("read approval detail: detail=%v err=%v", detail, err)
	}
	if detail.Status != "denied" {
		t.Errorf("stored approval status = %q, want denied", detail.Status)
	}
	if detail.Audit == nil || detail.Audit.EffectiveAction != "deny" || detail.Audit.DecisionReason != "work cancelled" {
		t.Errorf("audit = %+v, want effective_action deny, decision_reason work cancelled", detail.Audit)
	}
	if detail.Audit != nil && detail.Audit.ExecutionStatus != "not_executed" {
		t.Errorf("execution_status = %q, want not_executed", detail.Audit.ExecutionStatus)
	}
}

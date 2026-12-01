package llmrec

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// The usage sink sees exactly the calls that get an llm_usage row, including when
// no PostgreSQL recorder is configured (the run budget must still count them).
func TestUsageSinkSeesMeteredCallsWithoutPostgres(t *testing.T) {
	var got []llm.Usage
	ctx := WithUsageSink(context.Background(), func(u llm.Usage) { got = append(got, u) })

	rec := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	if _, _, _, err := rec.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].InputTokens != 7 || got[0].OutputTokens != 3 {
		t.Fatalf("sink calls = %+v, want one 7/3 usage", got)
	}

	// A call with no model and no tokens carries nothing worth metering: no row,
	// and the sink must not see it either.
	got = nil
	empty := Wrap(completeProvider{}, nil, "", "", "", "", func() bool { return false })
	empty.recordUsage(ctx, "1", 0, "worker", llm.Usage{}, 0, "ok")
	if len(got) != 0 {
		t.Fatalf("sink saw an empty call: %+v", got)
	}
}

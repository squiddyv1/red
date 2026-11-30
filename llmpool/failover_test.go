package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// collectAll consumes a stream without stopping on errors, so the generator
// reaches its terminal bookkeeping (a plain drain returns before it).
func collectAll(seq iter.Seq2[llm.StreamEvent, error]) []error {
	var errs []error
	for _, err := range seq {
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// assertCalls pins how many times each provider was asked. Both transports must
// walk the chain in order: 429 on a, 500 on b, success on c.
func assertCalls(t *testing.T, want int, provs ...*fakeProv) {
	t.Helper()
	for _, prov := range provs {
		if prov.calls != want {
			t.Fatalf("provider %q calls = %d, want %d", prov.name, prov.calls, want)
		}
	}
}

// assertTransientBookkeeping checks the shared failure bookkeeping: a first
// transient failure accumulates but does not open the breaker, and the member
// that served the request carries no state.
func assertTransientBookkeeping(t *testing.T, reg *Registry) {
	t.Helper()
	if reg.IsOpen(1) || reg.IsOpen(2) {
		t.Fatal("first transient failure tripped the breaker")
	}
	for _, id := range []int64{1, 2} {
		if got := reg.Get(id).Fails; got != 1 {
			t.Fatalf("profile %d Fails = %d, want 1 accumulated transient failure", id, got)
		}
	}
	if st := reg.Get(3); st.Fails != 0 || st.Trips != 0 {
		t.Fatalf("serving profile carries state: %+v", st)
	}
}

func TestStreamFailoverSequence(t *testing.T) {
	a, b, c := failProv("a", 429), failProv("b", 500), okProv("c", "hello")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b), member(3, "c", 1, c)}, reg)

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil || got != "hello" {
		t.Fatalf("Stream() = %q, %v, want hello", got, err)
	}
	assertCalls(t, 1, a, b, c)
	assertTransientBookkeeping(t, reg)
}

func TestCompleteFailoverSequence(t *testing.T) {
	a, b, c := failProv("a", 429), failProv("b", 500), okProv("c", "hello")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b), member(3, "c", 1, c)}, reg)

	msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil || msg.Text() != "hello" {
		t.Fatalf("Complete() = %q, %v, want hello", msg.Text(), err)
	}
	assertCalls(t, 1, a, b, c)
	assertTransientBookkeeping(t, reg)
}

// A 400 is not failover-eligible: both transports surface it without trying the
// backup and without recording a failure.
func TestNoFailoverOnBadRequest(t *testing.T) {
	cases := []struct {
		name string
		run  func(*Pool) error
	}{
		{"stream", func(p *Pool) error {
			_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
			return err
		}},
		{"complete", func(p *Pool) error {
			_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := failProv("a", 400), okProv("b", "x")
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

			err := tc.run(p)
			if err == nil || !strings.Contains(err.Error(), "status 400") {
				t.Fatalf("err = %v, want the 400 surfaced", err)
			}
			if b.calls != 0 {
				t.Fatalf("failed over on a 400 (backup calls=%d)", b.calls)
			}
			if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
				t.Fatalf("non-failover error was recorded as a failure: %+v", st)
			}
		})
	}
}

// Both transports reset the breaker on a terminal non-failover error: after an
// earlier transient failure, a 400 clears the accumulated failure count in
// Stream exactly as in Complete. The old Stream-only asymmetry was bug B3 /
// ticket 31; the assertion that pinned it was updated with this fix.
func TestNonFailoverBreakerReset(t *testing.T) {
	// The scripted provider fails transiently on its first call, then with a
	// non-failover 400 on the second.
	quiet := func(name string) *fakeProv {
		return &fakeProv{name: name, errs: []error{
			fmt.Errorf("anthropic: status 429: slow down"),
			fmt.Errorf("anthropic: status 400: bad request"),
		}}
	}

	t.Run("stream resets on non-failover", func(t *testing.T) {
		prov := quiet("a")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, prov)}, reg)

		if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); !errors.Is(err, ErrExhausted) {
			t.Fatalf("first attempt err = %v, want ErrExhausted", err)
		}
		if got := reg.Get(1).Fails; got != 1 {
			t.Fatalf("Fails after transient failure = %d, want 1", got)
		}

		errs := collectAll(p.Stream(context.Background(), llm.CompletionRequest{}))
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "status 400") {
			t.Fatalf("second attempt errors = %v, want the 400 surfaced", errs)
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("Stream non-failover error did not reset the breaker: %+v, want clean", st)
		}
	})

	t.Run("complete resets on non-failover", func(t *testing.T) {
		prov := quiet("a")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, prov)}, reg)

		if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, ErrExhausted) {
			t.Fatalf("first Complete err = %v, want ErrExhausted", err)
		}
		if got := reg.Get(1).Fails; got != 1 {
			t.Fatalf("Fails after transient failure = %d, want 1", got)
		}

		if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); err == nil || !strings.Contains(err.Error(), "status 400") {
			t.Fatalf("second Complete err = %v, want the 400 surfaced", err)
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("Complete non-failover error did not reset the breaker: %+v, want clean", st)
		}
	})
}

func TestCompleteExhaustedChainReportsClearly(t *testing.T) {
	a, b := failProv("a", 402), failProv("b", 402)
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("err = %v, want it to wrap ErrExhausted", err)
	}
	assertCalls(t, 1, a, b)
	if !reg.IsOpen(1) || !reg.IsOpen(2) {
		t.Fatal("hard failures should have tripped both breakers")
	}
}

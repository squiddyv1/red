package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// A fetched page can redirect to a name under the scope's domain that the
// operator never approved; resolving it before the gate decides would carry
// the label to DNS.
func TestWebFetchRedirectCheckGatesBeforeResolving(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("1", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	lookups := 0
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	refused := errors.New("target gate refused the hop")
	check := sandboxRedirectCheck(func() *sandbox.EgressPolicy { return pol },
		func(*http.Request, []*http.Request) error { return refused })

	req := httptest.NewRequest("GET", "http://c2vjcmv0.example.com/", nil)
	if err := check(req, nil); !errors.Is(err, refused) {
		t.Fatalf("redirect to an unapproved name: err=%v, want the gate's refusal", err)
	}
	if lookups != 0 {
		t.Fatalf("redirect hop was resolved %d time(s) before the gate decided", lookups)
	}
}

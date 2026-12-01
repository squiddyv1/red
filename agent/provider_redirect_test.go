package agent

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func redirectReq(t *testing.T, raw string) *http.Request {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Request{URL: u}
}

// TestSameOriginRedirect covers the policy applied to model clients when the
// caller supplies none: a 30x may not move the request (and its credential
// headers or keyed body) to another scheme or host.
func TestSameOriginRedirect(t *testing.T) {
	origin := redirectReq(t, "https://api.example.com/v1/messages")

	allowed := []string{
		"https://api.example.com/v1/messages/",
		"https://API.EXAMPLE.COM/v1/other",
	}
	for _, raw := range allowed {
		if err := sameOriginRedirect(redirectReq(t, raw), []*http.Request{origin}); err != nil {
			t.Fatalf("same-origin redirect to %s refused: %v", raw, err)
		}
	}

	refused := []string{
		"http://api.example.com/v1/messages", // scheme downgrade
		"https://attacker.example/v1/messages",
		"https://api.example.com.attacker.example/v1",
		"https://api.example.com:8443/v1/messages",
	}
	for _, raw := range refused {
		err := sameOriginRedirect(redirectReq(t, raw), []*http.Request{origin})
		if !errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("cross-origin redirect to %s returned %v, want http.ErrUseLastResponse", raw, err)
		}
	}

	if err := sameOriginRedirect(origin, nil); err != nil {
		t.Fatalf("the initial request must pass: %v", err)
	}

	chain := make([]*http.Request, 10)
	for i := range chain {
		chain[i] = origin
	}
	if err := sameOriginRedirect(origin, chain); err == nil || errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("an overlong redirect chain must fail with a real error, got %v", err)
	}
}

// A redirect that leaves the configured origin must not replay the credential
// headers: the 30x is returned to the caller instead of being followed.
func TestModelClientRefusesCrossOriginRedirectWithCredentials(t *testing.T) {
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
	}))
	t.Cleanup(target.Close)

	var gotAuth string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		http.Redirect(w, r, target.URL+"/v1/messages", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	client, err := quotaAwareHTTPClient("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	client.CheckRedirect = sameOriginRedirect // the policy NewProvider installs by default
	req, err := http.NewRequest(http.MethodPost, origin.URL+"/v1/messages", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer secret-key")
	req.Header.Set("x-api-key", "secret-key")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("the 30x must come back as a response, not an error: %v", err)
	}
	defer resp.Body.Close()
	if targetHits != 0 {
		t.Fatalf("cross-origin redirect was followed (%d hits on the target)", targetHits)
	}
	if gotAuth != "Bearer secret-key" {
		t.Fatalf("the origin should have seen its key once, got %q", gotAuth)
	}
}

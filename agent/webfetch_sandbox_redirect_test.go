package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// redirectProxy is a plain-HTTP forward proxy that records the absolute URL of
// every request it receives. It answers first with a 302 to location and any
// other URL with 200 and PROXIED_BODY; it never connects anywhere itself.
func redirectProxy(t *testing.T, first, location string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String())
		mu.Unlock()
		if r.URL.String() == first {
			http.Redirect(w, r, location, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("PROXIED_BODY"))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// sandboxWebFetchClient builds the WebFetch redirect check and proxy transport
// of a run in sandbox mode: the proxy is reached directly, and the redirect
// check is the one agentEnv.baseOptions installed.
func sandboxWebFetchClient(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID: "wf-redirect",
		// Literal addresses only: the policy's CheckURL never has to resolve a
		// name, so the test touches no DNS.
		ScopeCIDRs: []string{"127.0.0.1/32", "203.0.113.10/32", "203.0.113.11/32"},
	})
	opts := agentEnv{proxyAddr: proxyURL}.baseOptions(runInput{ctx: ctx})
	if opts.WebFetchCheckRedirect == nil {
		t.Fatal("the WebFetch redirect policy is not installed")
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		CheckRedirect: opts.WebFetchCheckRedirect,
		Transport:     &http.Transport{Proxy: http.ProxyURL(u)},
	}
}

func getThrough(t *testing.T, client *http.Client, rawURL string) (string, error) {
	t.Helper()
	resp, err := client.Get(rawURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	return string(buf[:n]), nil
}

// In ARTEX_SANDBOX=required mode, WebFetch through a proxy checks every
// redirect hop against the task's egress policy: the sandbox dialer only sees
// the proxy, so a hop to IMDS, a private address or an out-of-scope address
// must be refused before the proxy is asked for it.
func TestSandboxWebFetchProxyRedirectChecksEgressPolicy(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	const first = "http://203.0.113.10/start"
	for name, location := range map[string]string{
		"imds":             "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"out-of-scope":     "http://evil.example/collect",
		"private-address":  "http://10.1.2.3/admin",
		"loopback-address": "http://127.0.0.2:8080/",
	} {
		t.Run(name, func(t *testing.T) {
			proxy, seen := redirectProxy(t, first, location)
			client := sandboxWebFetchClient(t, proxy.URL)
			_, err := getThrough(t, client, first)
			if err == nil {
				t.Fatalf("the denied redirect target %s was followed", location)
			}
			if got := seen(); len(got) != 1 || got[0] != first {
				t.Fatalf("proxy log = %q, want only %s", got, first)
			}
		})
	}

	t.Run("in-scope hop is followed", func(t *testing.T) {
		const location = "http://203.0.113.11/next"
		proxy, seen := redirectProxy(t, first, location)
		client := sandboxWebFetchClient(t, proxy.URL)
		body, err := getThrough(t, client, first)
		if err != nil {
			t.Fatalf("in-scope hop refused: %v", err)
		}
		if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
			t.Fatalf("proxy log = %q, want %s then %s", got, first, location)
		}
		if body != "PROXIED_BODY" {
			t.Fatalf("body = %q, want PROXIED_BODY", body)
		}
	})
}

// Outside ARTEX_SANDBOX=required mode the WebFetch redirect handling is
// unchanged: no egress policy applies, so the proxy is asked for the hop.
func TestWebFetchProxyRedirectSandboxOffUnchanged(t *testing.T) {
	SetSandboxExecutor(nil)

	const first = "http://203.0.113.10/start"
	const location = "http://169.254.169.254/latest/meta-data/"
	proxy, seen := redirectProxy(t, first, location)
	client := sandboxWebFetchClient(t, proxy.URL)
	_, err := getThrough(t, client, first)
	if err != nil {
		t.Fatalf("sandbox off refused the hop: %v", err)
	}
	if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
		t.Fatalf("proxy log = %q, want %s then %s", got, first, location)
	}
}

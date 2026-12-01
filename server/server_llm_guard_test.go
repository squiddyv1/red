package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// TestModelGuardRefusesPrivateTargetsByDefault is the GHSA-7w8h assertion: the
// model-list handler may not be used to reach loopback, private or metadata
// addresses unless the exact host:port is allow-listed.
func TestModelGuardRefusesPrivateTargetsByDefault(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{})
	for _, raw := range []string{
		"http://127.0.0.1:11434/v1",
		"http://[::1]:8080/v1",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/",
		"http://10.0.0.5:8000/v1",
		"http://192.168.1.2/v1",
		"http://100.64.0.1/v1",
		"http://198.18.0.1/v1",
		"http://192.0.0.5/v1",
		"http://0.0.0.1/v1",
		"http://localhost:11434/v1",
		"http://models.localhost/v1",
		"socks5://127.0.0.1:9050",
		"file:///etc/passwd",
	} {
		if _, err := g.validateURL(context.Background(), raw, "endpoint"); err == nil {
			t.Errorf("%s should be refused", raw)
		}
	}
	for _, raw := range []string{"https://api.openai.com/v1", "https://8.8.8.8/v1"} {
		if _, err := g.validateURL(context.Background(), raw, "endpoint"); err != nil {
			t.Errorf("%s should be allowed: %v", raw, err)
		}
	}
}

func TestModelGuardAllowsListedPrivateEndpoint(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "127.0.0.1:11434, host.docker.internal:11434")
	g := newModelURLGuard(&Server{})
	if _, err := g.validateURL(context.Background(), "http://127.0.0.1:11434/v1", "endpoint"); err != nil {
		t.Fatalf("allow-listed loopback endpoint refused: %v", err)
	}
	if err := g.blockDial("", "127.0.0.1:11434", nil); err != nil {
		t.Fatalf("dial of the allow-listed address refused: %v", err)
	}
	// The same host on another port is not the listed route.
	if err := g.blockDial("", "127.0.0.1:9999", nil); err == nil {
		t.Fatal("a different port on the allow-listed host must be refused")
	}
	if err := g.blockDial("", "169.254.169.254:80", nil); err == nil {
		t.Fatal("metadata must stay refused even with an allow-list")
	}
}

func TestModelGuardDefaultOllama(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{})
	if err := g.blockDial("", "127.0.0.1:11434", nil); err == nil {
		t.Fatal("the code-owned Ollama default must not be dialable until it is allowed")
	}
	g.allowDefaultOllama()
	if err := g.blockDial("", "127.0.0.1:11434", nil); err != nil {
		t.Fatalf("the code-owned Ollama default must dial: %v", err)
	}
}

func TestModelGuardLoopbackSeam(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{allowLoopbackModels: true})
	if _, err := g.validateURL(context.Background(), "http://127.0.0.1:43210/v1", "endpoint"); err != nil {
		t.Fatalf("loopback seam must allow a local test endpoint: %v", err)
	}
	if _, err := g.validateURL(context.Background(), "http://169.254.169.254/", "endpoint"); err == nil {
		t.Fatal("the loopback seam must not allow metadata")
	}
}

func TestModelGuardResolvesNames(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "internal.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}}
	g := newModelURLGuard(s)
	if _, err := g.validateURL(context.Background(), "https://public.example/v1", "endpoint"); err != nil {
		t.Fatalf("a public name should pass: %v", err)
	}
	if _, err := g.validateURL(context.Background(), "https://internal.example/v1", "endpoint"); err == nil {
		t.Fatal("a name resolving into RFC1918 must be refused")
	}

	// The exact host:port allow-list entry covers the resolved address too.
	g = newModelURLGuard(s)
	g.privateEndpoints["internal.example:443"] = true
	if _, err := g.validateURL(context.Background(), "https://internal.example/v1", "endpoint"); err != nil {
		t.Fatalf("an allow-listed name should pass: %v", err)
	}
	if err := g.blockDial("", "10.0.0.5:443", nil); err != nil {
		t.Fatalf("the allow-listed name's resolved address must dial: %v", err)
	}
	if err := g.blockDial("", "10.0.0.5:8443", nil); err == nil {
		t.Fatal("another port on the resolved address must be refused")
	}
}

func TestModelGuardRedirects(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	g := newModelURLGuard(&Server{})
	via := []*http.Request{httptest.NewRequest(http.MethodGet, "https://8.8.8.8/v1", nil)}

	// Cross-origin redirects are validated as new targets, not followed blindly.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9999/v1", nil)
	if err := g.CheckRedirect(req, via); err == nil {
		t.Fatal("a redirect to loopback must be refused")
	}
	// Same-host scheme downgrades are refused outright.
	req = httptest.NewRequest(http.MethodGet, "http://8.8.8.8/v1", nil)
	err := g.CheckRedirect(req, via)
	if err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("a scheme downgrade must be refused, got %v", err)
	}
	// A public HTTPS target passes.
	req = httptest.NewRequest(http.MethodGet, "https://8.8.8.8/next", nil)
	if err := g.CheckRedirect(req, via); err != nil {
		t.Fatalf("a public same-scheme redirect should pass: %v", err)
	}
}

func TestIsBlockedModelAddrRanges(t *testing.T) {
	s := &Server{}
	cases := []struct {
		addr         string
		allowPrivate bool
		want         bool
	}{
		{"8.8.8.8", false, false},
		{"2606:4700::1111", false, false},
		{"10.0.0.5", false, true},
		{"10.0.0.5", true, false},
		{"172.16.3.4", true, false},
		{"192.168.1.10", true, false},
		{"fd00::1", true, false},
		{"127.0.0.1", true, false},
		{"100.64.0.1", false, true},
		{"100.64.0.1", true, false},
		{"198.18.0.1", true, false},
		{"169.254.169.254", true, true},
		{"100.100.100.200", true, true},
		{"168.63.129.16", true, true},
		{"fd00:ec2::254", true, true},
		{"fe80::1", true, true},
		{"0.0.0.1", true, true},
		{"192.0.0.5", true, true},
		{"240.0.0.1", true, true},
		{"64:ff9b::8.8.8.8", false, false},
		{"64:ff9b::10.0.0.5", false, true},
		{"64:ff9b::10.0.0.5", true, false},
		{"64:ff9b::169.254.169.254", true, true},
		{"64:ff9b::127.0.0.1", true, false},
		{"2002:808:808::", false, false},
		{"2002:a00:5::", true, false},
		{"2002:a9fe:a9fe::", true, true},
		{"64:ff9b:1::1", true, true},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		if got := s.isBlockedModelAddr(addr, tc.allowPrivate); got != tc.want {
			t.Errorf("isBlockedModelAddr(%s, allowPrivate=%v) = %v, want %v", tc.addr, tc.allowPrivate, got, tc.want)
		}
	}
}

func TestParsePrivateModelEndpoints(t *testing.T) {
	got := parsePrivateModelEndpoints(" 127.0.0.1:11434 , [::1]:8080,host.docker.internal:11434, bad, host:0, a:b:c, 10.0.0.1:70000 ")
	want := map[string]bool{
		"127.0.0.1:11434":            true,
		"[::1]:8080":                 true,
		"host.docker.internal:11434": true,
	}
	if len(got) != len(want) {
		t.Fatalf("parsePrivateModelEndpoints = %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing entry %q in %v", k, got)
		}
	}
}

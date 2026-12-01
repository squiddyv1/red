package server

import (
	"encoding/json"
	"slices"
	"testing"
)

// A stored MCP env of JSON null used to decode to a nil map, and
// syncBrowserMCPProxy then assigned NODE_EXTRA_CA_CERTS into it, panicking on
// every startup that had traffic capture on.
func TestJSONStrMapJSONNull(t *testing.T) {
	m := jsonStrMap(json.RawMessage("null"))
	if m == nil {
		t.Fatal("JSON null must decode to an empty map, not nil")
	}
	m["NODE_EXTRA_CA_CERTS"] = "/tmp/ca.pem"
	if m["NODE_EXTRA_CA_CERTS"] != "/tmp/ca.pem" {
		t.Fatal("decoded map must be writable")
	}

	if empty := jsonStrMap(nil); empty == nil {
		t.Fatal("empty input must decode to an empty map")
	}

	if got := jsonStrMap(json.RawMessage(`{"FOO":"bar"}`)); got["FOO"] != "bar" {
		t.Fatalf("got %#v", got)
	}

	if invalid := jsonStrMap(json.RawMessage(`["not","an","object"]`)); invalid == nil {
		t.Fatal("invalid JSON must decode to an empty map")
	}
}

// The browser MCP args carry the flags the capture sync must keep; only the
// proxy pair is stripped.
func TestStripProxyArgsLeavesBrowserMCPFlags(t *testing.T) {
	in := []string{"--headless", "--browser", "chromium", "--proxy-server", "http://127.0.0.1:8788"}
	got := stripProxyArgs(in)
	want := []string{"--headless", "--browser", "chromium"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if in[3] != "--proxy-server" {
		t.Fatal("input mutated")
	}

	equals := []string{"--headless", "--proxy-server=http://127.0.0.1:8788", "--browser", "chromium"}
	got = stripProxyArgs(equals)
	if !slices.Equal(got, want) {
		t.Fatalf("equals form: got %q, want %q", got, want)
	}
}

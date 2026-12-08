package server

import (
	"errors"
	"strings"
	"testing"
)

type fakeGlobalProxyReader struct {
	val string
	ok  bool
	err error
}

func (f fakeGlobalProxyReader) GetSetting(key string) (string, bool, error) {
	if key != settingGlobalProxy {
		return "", false, errors.New("unexpected setting key: " + key)
	}
	return f.val, f.ok, f.err
}

// A global_proxy read error must not look like "no proxy set": that would
// silently send all egress direct.
func TestManagerFailsClosedOnGlobalProxyReadError(t *testing.T) {
	dbErr := errors.New("dial tcp 127.0.0.1:5432: connect: connection refused")
	m := &Manager{globalProxy: "http://user:s3cr3t@proxy.corp:3128"}

	err := m.loadGlobalProxy(fakeGlobalProxyReader{err: dbErr})
	if err == nil {
		t.Fatalf("loadGlobalProxy returned nil on a read error; globalProxy=%q", m.GlobalProxy())
	}
	if !errors.Is(err, dbErr) {
		t.Fatalf("error = %v, want wrapped %v", err, dbErr)
	}
	if !strings.Contains(err.Error(), settingGlobalProxy) {
		t.Fatalf("error %q should name %q", err.Error(), settingGlobalProxy)
	}
	if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "proxy.corp") {
		t.Fatalf("error leaked proxy credentials or host: %q", err.Error())
	}
	if got := m.GlobalProxy(); got != "http://user:s3cr3t@proxy.corp:3128" {
		t.Fatalf("failed read overwrote the existing globalProxy with %q", got)
	}

	// A fresh manager must fail closed too, not default to direct egress.
	fresh := &Manager{}
	if err := fresh.loadGlobalProxy(fakeGlobalProxyReader{err: dbErr}); err == nil {
		t.Fatalf("fresh manager loadGlobalProxy returned nil on a read error")
	}
}

// An absent setting clears the proxy to direct egress; a stored value is
// trimmed and applied.
func TestManagerLoadGlobalProxyUnsetAndTrim(t *testing.T) {
	m := &Manager{globalProxy: "http://old.corp:3128"}
	if err := m.loadGlobalProxy(fakeGlobalProxyReader{}); err != nil {
		t.Fatalf("loadGlobalProxy(unset) = %v, want nil", err)
	}
	if got := m.GlobalProxy(); got != "" {
		t.Fatalf("GlobalProxy() = %q, want empty (direct)", got)
	}
	const want = "http://user:s3cr3t@proxy.corp:3128"
	if err := m.loadGlobalProxy(fakeGlobalProxyReader{val: "  " + want + "  ", ok: true}); err != nil {
		t.Fatalf("loadGlobalProxy(valid) = %v, want nil", err)
	}
	if got := m.GlobalProxy(); got != want {
		t.Fatalf("GlobalProxy() = %q, want %q", got, want)
	}
}

func TestManagerLoadGlobalProxyNilStoreFailsClosed(t *testing.T) {
	m := &Manager{}
	if err := m.loadGlobalProxy(nil); err == nil {
		t.Fatal("loadGlobalProxy(nil) returned nil, want error")
	}
}

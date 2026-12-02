package sandbox

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestEgressProxyReadyFiresAfterBothListenersBind is the proxy-side half of the
// readiness contract: the mark the runner waits for must not be observable
// before the HTTP and SOCKS5 listeners both accept connections.
func TestEgressProxyReadyFiresAfterBothListenersBind(t *testing.T) {
	pol, err := NewEgressPolicy("ready-task", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ep := NewEgressProxy(pol)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan error, 1)
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- ep.ListenAndServe(ctx, "127.0.0.1:0", "127.0.0.1:0", func() {
			ready <- dialListeners(ep.httpLn, ep.socksLn)
		})
	}()

	select {
	case err := <-ready:
		if err != nil {
			t.Fatalf("ready fired before both listeners accepted connections: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ready callback never fired")
	}

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("ListenAndServe: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndServe did not return after cancellation")
	}
}

// TestEgressProxyReadyNotFiredWhenSocksBindFails: if either listener cannot
// bind, the proxy fails and never advertises readiness.
func TestEgressProxyReadyNotFiredWhenSocksBindFails(t *testing.T) {
	pol, err := NewEgressPolicy("ready-task", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ep := NewEgressProxy(pol)

	blocked, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()

	called := false
	err = ep.ListenAndServe(context.Background(), "127.0.0.1:0", blocked.Addr().String(), func() { called = true })
	if err == nil {
		t.Fatal("ListenAndServe succeeded although the SOCKS5 port was taken")
	}
	if called {
		t.Fatal("ready fired although the SOCKS5 listener could not bind")
	}
}

func dialListeners(lns ...net.Listener) error {
	for _, ln := range lns {
		if ln == nil {
			return errors.New("listener is nil when ready fires")
		}
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			return err
		}
		_ = c.Close()
	}
	return nil
}

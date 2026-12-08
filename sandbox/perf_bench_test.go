package sandbox

// Perf-survey benchmarks for the sandbox egress proxy hot path. Run with
// -run '^$' -bench ... ; no database needed.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// benchTLSTarget serves HTTPS with an ECDSA certificate: httptest's RSA-2048
// default would charge ~2.5 ms of RSA signing per handshake to the target,
// swamping the proxy cost this benchmark is about.
func benchTLSTarget(b *testing.B) *httptest.Server {
	b.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		b.Fatal(err)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	b.Cleanup(srv.Close)
	return srv
}

// benchEgress starts an egress proxy on a free loopback port with a policy that
// allows 127.0.0.0/8 and localhost.
func benchEgress(b *testing.B, logger *EgressLogger) (*EgressProxy, string) {
	b.Helper()
	policy, err := NewEgressPolicy("bench", []string{"localhost"}, []string{"127.0.0.0/8"}, logger)
	if err != nil {
		b.Fatal(err)
	}
	ep := NewEgressProxy(policy)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	go func() { _ = ep.httpServer.Serve(ln) }()
	b.Cleanup(func() {
		_ = ep.httpServer.Close()
		if logger != nil {
			logger.Close()
		}
	})
	return ep, "http://" + ln.Addr().String()
}

func runConcBench(b *testing.B, conc int, do func() error) {
	b.Helper()
	base, rem := b.N/conc, b.N%conc
	errCh := make(chan error, conc)
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < conc; w++ {
		n := base
		if w < rem {
			n++
		}
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for i := 0; i < n; i++ {
				if err := do(); err != nil {
					errCh <- err
					return
				}
			}
		}(n)
	}
	wg.Wait()
	elapsed := time.Since(start)
	select {
	case err := <-errCh:
		b.Fatal(err)
	default:
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "req/s")
}

func benchTarget(b *testing.B) *httptest.Server {
	b.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	b.Cleanup(srv.Close)
	return srv
}

func benchProxyClient(b *testing.B, proxyURL string) *http.Client {
	b.Helper()
	u, _ := url.Parse(proxyURL)
	tr := &http.Transport{Proxy: http.ProxyURL(u), MaxIdleConns: 256, MaxIdleConnsPerHost: 64}
	b.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// BenchmarkEgressPlainHTTP is the sandbox scanner path for absolute-URI HTTP:
// per request the proxy resolves DNS, opens a new upstream TCP connection
// (DisableKeepAlives in handlePlainHTTP), copies the response, and writes one
// audit line.
func BenchmarkEgressPlainHTTP(b *testing.B) {
	target := benchTarget(b)
	_, proxyURL := benchEgress(b, nil)
	for _, conc := range []int{1, 16, 64} {
		b.Run(fmt.Sprintf("ip-conc%d", conc), func(b *testing.B) {
			client := benchProxyClient(b, proxyURL)
			u := target.URL + "/probe"
			b.ReportAllocs()
			b.ResetTimer()
			runConcBench(b, conc, func() error {
				resp, err := client.Get(u)
				if err != nil {
					return err
				}
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return err
			})
		})
	}
}

// BenchmarkEgressPlainHTTPDNS is the same path addressed by hostname, so every
// connection also pays a resolver lookup: DialPinned has no cache.
func BenchmarkEgressPlainHTTPDNS(b *testing.B) {
	target := benchTarget(b)
	_, proxyURL := benchEgress(b, nil)
	for _, conc := range []int{1, 16, 64} {
		b.Run(fmt.Sprintf("dns-conc%d", conc), func(b *testing.B) {
			client := benchProxyClient(b, proxyURL)
			u := "http://localhost:" + portOf(b, target.URL) + "/probe"
			b.ReportAllocs()
			b.ResetTimer()
			runConcBench(b, conc, func() error {
				resp, err := client.Get(u)
				if err != nil {
					return err
				}
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return err
			})
		})
	}
}

// BenchmarkEgressPlainHTTPAuditLog adds the per-connection JSONL audit line
// (stdout + file), which every allowed connection pays.
func BenchmarkEgressPlainHTTPAuditLog(b *testing.B) {
	target := benchTarget(b)
	logger := NewEgressLogger("bench", b.TempDir()+"/egress.jsonl", io.Discard)
	_, proxyURL := benchEgress(b, logger)
	client := benchProxyClient(b, proxyURL)
	u := target.URL + "/probe"
	b.ReportAllocs()
	b.ResetTimer()
	runConcBench(b, 16, func() error {
		resp, err := client.Get(u)
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return err
	})
}

// BenchmarkEgressHTTPSConnect is the scanner path for https targets: CONNECT
// tunnel establishment (policy + DNS + dial + hijack + audit) per connection,
// then one TLS request through it.
func BenchmarkEgressHTTPSConnect(b *testing.B) {
	target := benchTLSTarget(b)
	_, proxyURL := benchEgress(b, nil)
	u, _ := url.Parse(proxyURL)
	for _, conc := range []int{1, 16, 64} {
		b.Run(fmt.Sprintf("conc%d", conc), func(b *testing.B) {
			tr := &http.Transport{
				Proxy:               http.ProxyURL(u),
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
				MaxIdleConns:        256,
				MaxIdleConnsPerHost: 64,
				// A fresh tunnel per request, as ffuf does by default.
				DisableKeepAlives: true,
			}
			b.Cleanup(tr.CloseIdleConnections)
			client := &http.Client{Transport: tr, Timeout: 30 * time.Second}
			u2 := target.URL + "/probe"
			b.ReportAllocs()
			b.ResetTimer()
			runConcBench(b, conc, func() error {
				resp, err := client.Get(u2)
				if err != nil {
					return err
				}
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return err
			})
		})
	}
}

// BenchmarkDialPinned isolates one policy decision + dial + audit line.
func BenchmarkDialPinned(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	policy, err := NewEgressPolicy("bench", []string{"localhost"}, []string{"127.0.0.0/8"}, nil)
	if err != nil {
		b.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	for _, host := range []string{"127.0.0.1", "localhost"} {
		b.Run(host, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c, _, err := policy.DialPinned(b.Context(), host, port, "http")
				if err != nil {
					b.Fatal(err)
				}
				c.Close()
			}
		})
	}
}

// BenchmarkDNSLookupLocalHost is the resolver cost DialPinned pays per new
// connection for a hostname (it has no cache).
func BenchmarkDNSLookupLocalHost(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := net.DefaultResolver.LookupNetIP(b.Context(), "ip", "localhost"); err != nil {
			b.Fatal(err)
		}
	}
}

func portOf(b *testing.B, raw string) string {
	b.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		b.Fatal(err)
	}
	_, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		b.Fatal(err)
	}
	return port
}

package traffic

// Perf-survey benchmarks for the capture path (see .scratch/perf/survey-traffic.md).
// They are benchmarks, not tests: run with -run '^$' -bench ... . Records are
// written to b.TempDir() (TMPDIR), so set TMPDIR to an ext4 path to measure the
// deployment's commit cost instead of tmpfs.

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

func benchFreeAddr(b *testing.B) string {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// benchOpen opens a recording store/proxy that no benchmark starts.
func benchOpen(b *testing.B) *Traffic {
	b.Helper()
	tr, err := Open(b.TempDir(), benchFreeAddr(b))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = tr.Close() })
	return tr
}

// benchStartProxy starts the proxy and waits until it accepts connections.
func benchStartProxy(b *testing.B) (*Traffic, string) {
	b.Helper()
	addr := benchFreeAddr(b)
	tr, err := Open(b.TempDir(), addr)
	if err != nil {
		b.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	b.Cleanup(func() {
		_ = tr.proxy.Close()
		_ = tr.Close()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			b.Fatal("proxy did not listen")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return tr, "http://" + addr
}

func benchClient(b *testing.B, tr *Traffic, proxyURL string, keepAlive bool) *http.Client {
	b.Helper()
	pem, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		b.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		b.Fatal("no CA")
	}
	u, _ := url.Parse(proxyURL)
	tr2 := &http.Transport{
		Proxy: http.ProxyURL(u),
		// Scanners verify nothing (-k); the MITM cert for a bare IP has no IP SAN.
		TLSClientConfig:     &tls.Config{RootCAs: pool, InsecureSkipVerify: true},
		MaxIdleConns:        1024,
		MaxIdleConnsPerHost: 256,
		DisableKeepAlives:   !keepAlive,
	}
	b.Cleanup(tr2.CloseIdleConnections)
	return &http.Client{Transport: tr2, Timeout: 30 * time.Second}
}

// jsonBody builds a text body of roughly n bytes, shaped like an API payload.
func jsonBody(n int) []byte {
	var sb strings.Builder
	sb.Grow(n + 128)
	sb.WriteString(`{"data":[`)
	for i := 0; sb.Len() < n; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"id":%d,"name":"asset-%d","status":"ok","tags":["web","prod"],"detail":"%s"}`,
			i, i, strings.Repeat("abcdefgh", 4))
	}
	sb.WriteString(`]}`)
	return []byte(sb.String())
}

func gzipped(b *testing.B, raw []byte) []byte {
	b.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		b.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		b.Fatal(err)
	}
	return buf.Bytes()
}

// --- storage path -----------------------------------------------------------

// BenchmarkRecordViews is the whole per-exchange storage path (spill, heads,
// one transaction: exchange row, bodies, blob refs, FTS, commit), without the
// proxy or HTTP. b/op shows how many bytes the recorder allocates per exchange.
func BenchmarkRecordViews(b *testing.B) {
	reqBody := []byte(`{"q":"' OR 1=1--","page":1}`)
	cases := []struct {
		name string
		req  []byte
		resp []byte
		ct   string
		enc  string
	}{
		{"small2k", reqBody, jsonBody(2 << 10), "application/json", ""},
		{"medium64k", reqBody, jsonBody(64 << 10), "application/json", ""},
		{"html20k", reqBody, jsonBody(20 << 10), "text/html", ""},
		{"large1m", reqBody, jsonBody(1 << 20), "application/json", ""},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			tr := benchOpen(b)
			u, _ := url.Parse("http://target.example/api/v1/items?id=7")
			hdr := http.Header{"Content-Type": {"application/json"}, "User-Agent": {"nuclei/v3"}}
			rq := requestView{method: "GET", url: u, proto: "HTTP/1.1", header: hdr, body: tc.req}
			rh := http.Header{"Content-Type": {tc.ct}, "Server": {"nginx"}, "Content-Length": {fmt.Sprint(len(tc.resp))}}
			if tc.enc != "" {
				rh.Set("Content-Encoding", tc.enc)
			}
			rs := responseView{status: 200, header: rh, body: tc.resp}
			b.SetBytes(int64(len(tc.req) + len(tc.resp)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				tr.recordViews(rq, rs, nil)
			}
		})
	}
}

// BenchmarkRecordViewsNoFTS isolates the full-text index: same exchange with the
// FTS insert disabled. The difference is what the trigram index costs per capture.
func BenchmarkRecordViewsNoFTS(b *testing.B) {
	tr := benchOpen(b)
	tr.fts = false
	u, _ := url.Parse("http://target.example/api/v1/items?id=7")
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
		header: http.Header{"User-Agent": {"nuclei/v3"}}, body: []byte(`{"q":"x"}`)}
	rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}},
		body: jsonBody(2 << 10)}
	b.SetBytes(int64(len(rs.body) + len(rq.body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tr.recordViews(rq, rs, nil)
	}
}

// BenchmarkRecordViewsGzip records a gzip response body (what the MITM hands
// over: nothing decompresses it). Its FTS text is the compressed bytes, so this
// measures what the recorder pays for an encoded body.
func BenchmarkRecordViewsGzip(b *testing.B) {
	tr := benchOpen(b)
	raw := jsonBody(2 << 10)
	enc := gzipped(b, raw)
	u, _ := url.Parse("http://target.example/api/v1/items?id=7")
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
		header: http.Header{"User-Agent": {"nuclei/v3"}, "Accept-Encoding": {"gzip"}}, body: nil}
	rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}},
		body: enc}
	b.SetBytes(int64(len(enc)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tr.recordViews(rq, rs, nil)
	}
}

// BenchmarkSpill isolates body placement: inline vs sha256+file write.
func BenchmarkSpill(b *testing.B) {
	body := jsonBody(1 << 20)
	cases := []struct {
		name string
		body []byte
	}{
		{"inline256b", body[:256]},
		{"inline200k", body[:200<<10]},
		{"spill1m", body},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			tr := benchOpen(b)
			b.SetBytes(int64(len(tc.body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = tr.spill(tc.body, "application/json")
			}
		})
	}
}

// BenchmarkRecordViewsDurability compares the default SQLite settings with
// synchronous=OFF and a larger WAL autocheckpoint, to show how much of the
// per-exchange cost is the commit itself. This is an experiment, not a proposal
// to turn durability off.
func BenchmarkRecordViewsDurability(b *testing.B) {
	cases := []struct {
		name   string
		pragma string
	}{
		{"default", ""},
		{"sync-off", "PRAGMA synchronous=OFF"},
		{"autocheckpoint-10000", "PRAGMA wal_autocheckpoint=10000"},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			tr := benchOpen(b)
			tr.db.SetMaxOpenConns(1)
			if tc.pragma != "" {
				if _, err := tr.db.Exec(tc.pragma); err != nil {
					b.Fatal(err)
				}
			}
			u, _ := url.Parse("http://target.example/api/v1/items?id=7")
			rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
				header: http.Header{"User-Agent": {"nuclei/v3"}}, body: nil}
			rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}},
				body: jsonBody(2 << 10)}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				tr.recordViews(rq, rs, nil)
			}
		})
	}
}

// TestCaptureWriteAmplification reports disk bytes the index grows per captured
// exchange (database + WAL), with and without the full-text index. Skips unless
// ARTEX_PERF_LATENCY=1.
func TestCaptureWriteAmplification(t *testing.T) {
	if os.Getenv("ARTEX_PERF_LATENCY") == "" {
		t.Skip("set ARTEX_PERF_LATENCY=1 to run")
	}
	run := func(t *testing.T, fts bool, n int) {
		dir := t.TempDir()
		tr, err := Open(dir, freeAddrT(t))
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		if !fts {
			tr.fts = false
		}
		u, _ := url.Parse("http://target.example/api/v1/items?id=7")
		rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
			header: http.Header{"User-Agent": {"nuclei/v3"}}, body: nil}
		rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}},
			body: jsonBody(2 << 10)}
		for i := 0; i < n; i++ {
			tr.recordViews(rq, rs, nil)
		}
		_ = tr.db.Close()
		var total int64
		for _, name := range []string{"index.sqlite", "index.sqlite-wal", "index.sqlite-shm"} {
			if st, err := os.Stat(dir + "/_index/" + name); err == nil {
				total += st.Size()
			}
		}
		t.Logf("fts=%v: %d exchanges, %.2f MB on disk, %.0f bytes/exchange (body 2 KiB)", fts, n, float64(total)/(1<<20), float64(total)/float64(n))
	}
	t.Run("with-fts", func(t *testing.T) { run(t, true, 500) })
	t.Run("no-fts", func(t *testing.T) { run(t, false, 500) })
}

// --- proxy throughput --------------------------------------------------------

// runConc runs b.N requests spread over conc goroutines, then reports req/s.
func runConc(b *testing.B, conc int, do func() error) {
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

type benchTarget struct {
	srv *httptest.Server
}

func newBenchTarget(b *testing.B, size int, gz bool) *benchTarget {
	b.Helper()
	body := jsonBody(size)
	var respBody []byte = body
	if gz {
		respBody = gzipped(b, body)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if gz {
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(respBody)))
		w.WriteHeader(200)
		_, _ = w.Write(respBody)
	}))
	b.Cleanup(srv.Close)
	return &benchTarget{srv: srv}
}

func newBenchTLSTarget(b *testing.B, size int) *benchTarget {
	b.Helper()
	body := jsonBody(size)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.WriteHeader(200)
		_, _ = w.Write(body)
	}))
	// ECDSA target cert: httptest's default RSA-2048 cert would charge ~2.5 ms of
	// RSA-PSS signing per handshake to the *target*, hiding the proxy's own cost.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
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
	return &benchTarget{srv: srv}
}

// BenchmarkProxyCaptureHTTP is end-to-end: client -> recording MITM proxy ->
// httptest target, one recorded exchange per request. This is the scanner path
// (nuclei/ffuf with HTTP_PROXY set), measured at 1, 16 and 64 in flight.
func BenchmarkProxyCaptureHTTP(b *testing.B) {
	target := newBenchTarget(b, 2<<10, false)
	tr, proxyURL := benchStartProxy(b)
	for _, conc := range []int{1, 16, 64} {
		b.Run(fmt.Sprintf("2k-conc%d", conc), func(b *testing.B) {
			client := benchClient(b, tr, proxyURL, true)
			targetURL := target.srv.URL + "/api/items?id=1"
			b.SetBytes(int64(2 << 10))
			b.ReportAllocs()
			b.ResetTimer()
			runConc(b, conc, func() error {
				resp, err := client.Get(targetURL)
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

// BenchmarkProxyCaptureHTTPNoKeepAlive models ffuf's default: a fresh client
// connection per request (CONNECT + TLS handshake for https, plain dial here).
func BenchmarkProxyCaptureHTTPNoKeepAlive(b *testing.B) {
	target := newBenchTarget(b, 2<<10, false)
	tr, proxyURL := benchStartProxy(b)
	for _, conc := range []int{1, 16} {
		b.Run(fmt.Sprintf("2k-conc%d", conc), func(b *testing.B) {
			client := benchClient(b, tr, proxyURL, false)
			targetURL := target.srv.URL + "/api/items?id=1"
			b.ReportAllocs()
			b.ResetTimer()
			runConc(b, conc, func() error {
				resp, err := client.Get(targetURL)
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

// BenchmarkProxyCaptureHTTPS is the same path with a TLS target: the proxy
// terminates the scanner's TLS, records, and re-encrypts to the target.
func BenchmarkProxyCaptureHTTPS(b *testing.B) {
	target := newBenchTLSTarget(b, 2<<10)
	tr, proxyURL := benchStartProxy(b)
	for _, conc := range []int{1, 16, 64} {
		b.Run(fmt.Sprintf("2k-conc%d", conc), func(b *testing.B) {
			client := benchClient(b, tr, proxyURL, true)
			targetURL := target.srv.URL + "/api/items?id=1"
			b.SetBytes(int64(2 << 10))
			b.ReportAllocs()
			b.ResetTimer()
			runConc(b, conc, func() error {
				resp, err := client.Get(targetURL)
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

// BenchmarkProxyCaptureHTTPSNoKeepAlive is a scanner that reconnects per
// request: every request pays the MITM certificate + TLS handshakes.
func BenchmarkProxyCaptureHTTPSNoKeepAlive(b *testing.B) {
	target := newBenchTLSTarget(b, 2<<10)
	tr, proxyURL := benchStartProxy(b)
	for _, conc := range []int{1, 16} {
		b.Run(fmt.Sprintf("2k-conc%d", conc), func(b *testing.B) {
			client := benchClient(b, tr, proxyURL, false)
			targetURL := target.srv.URL + "/api/items?id=1"
			b.ReportAllocs()
			b.ResetTimer()
			runConc(b, conc, func() error {
				resp, err := client.Get(targetURL)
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

// BenchmarkProxyCaptureHTTPGzip measures an encoded 2 KB response through the
// proxy: the recorder stores the compressed bytes as-is.
func BenchmarkProxyCaptureHTTPGzip(b *testing.B) {
	target := newBenchTarget(b, 2<<10, true)
	tr, proxyURL := benchStartProxy(b)
	for _, conc := range []int{1, 16} {
		b.Run(fmt.Sprintf("2k-conc%d", conc), func(b *testing.B) {
			client := benchClient(b, tr, proxyURL, true)
			targetURL := target.srv.URL + "/api/items?id=1"
			b.ReportAllocs()
			b.ResetTimer()
			runConc(b, conc, func() error {
				resp, err := client.Get(targetURL)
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

// benchRules builds n enabled rules that match nothing (typical: a handful of
// rewrite rules that only touch a few hosts). Every request still walks them.
func benchRules(b *testing.B, n int) *rewrite.Set {
	b.Helper()
	rs := make([]rewrite.Rule, 0, n)
	for i := 0; i < n; i++ {
		rs = append(rs, rewrite.Rule{
			ID: int64(i + 1), Name: fmt.Sprintf("r%d", i), Enabled: true,
			Phase: rewrite.PhaseRequest,
			Matchers: rewrite.Matchers{
				Host:     "never-matches.example",
				URLRegex: `^/nope/\d+$`,
			},
			Actions: []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "X-Test", Value: "1"}},
		})
	}
	return rewrite.Compile(rs, rewrite.Options{})
}

// BenchmarkProxyCaptureHTTPRules is the same 2 KB capture with 50 rewrite rules
// published: their per-request sweep is on the hot path.
func BenchmarkProxyCaptureHTTPRules(b *testing.B) {
	target := newBenchTarget(b, 2<<10, false)
	tr, proxyURL := benchStartProxy(b)
	tr.SetRewriteRules(benchRules(b, 50))
	b.Run("2k-rules50-conc16", func(b *testing.B) {
		client := benchClient(b, tr, proxyURL, true)
		targetURL := target.srv.URL + "/api/items?id=1"
		b.ReportAllocs()
		b.ResetTimer()
		runConc(b, 16, func() error {
			resp, err := client.Get(targetURL)
			if err != nil {
				return err
			}
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return err
		})
	})
}

// TestCaptureLatencyDistribution prints per-exchange latency percentiles for
// the direct storage path and for the proxy at 64 in flight. It is a test (not a
// benchmark) so it can collect individual samples; it skips unless
// ARTEX_PERF_LATENCY=1.
func TestCaptureLatencyDistribution(t *testing.T) {
	if os.Getenv("ARTEX_PERF_LATENCY") == "" {
		t.Skip("set ARTEX_PERF_LATENCY=1 to run")
	}
	report := func(name string, samples []time.Duration) {
		slices.Sort(samples)
		p := func(q float64) time.Duration { return samples[int(float64(len(samples)-1)*q)] }
		t.Logf("%s n=%d p50=%v p90=%v p99=%v max=%v", name, len(samples),
			p(0.50).Round(time.Microsecond), p(0.90).Round(time.Microsecond),
			p(0.99).Round(time.Microsecond), samples[len(samples)-1].Round(time.Microsecond))
	}

	t.Run("record-2k", func(t *testing.T) {
		tr := benchOpenT(t)
		u, _ := url.Parse("http://target.example/api/v1/items?id=7")
		rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
			header: http.Header{"User-Agent": {"nuclei/v3"}}, body: nil}
		rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}},
			body: jsonBody(2 << 10)}
		samples := make([]time.Duration, 0, 2000)
		for i := 0; i < 2000; i++ {
			start := time.Now()
			tr.recordViews(rq, rs, nil)
			samples = append(samples, time.Since(start))
		}
		report("record-2k", samples)
	})

	t.Run("proxy-2k-conc64", func(t *testing.T) {
		target := newBenchTargetT(t, 2<<10)
		tr, proxyURL := benchStartProxyT(t)
		client := benchClientT(t, tr, proxyURL, true)
		targetURL := target.URL + "/api/items?id=1"
		const workers, per = 64, 40
		samples := make([][]time.Duration, workers)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < per; i++ {
					start := time.Now()
					resp, err := client.Get(targetURL)
					if err != nil {
						t.Error(err)
						return
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					samples[w] = append(samples[w], time.Since(start))
				}
			}(w)
		}
		wg.Wait()
		all := make([]time.Duration, 0, workers*per)
		for _, s := range samples {
			all = append(all, s...)
		}
		report("proxy-2k-conc64", all)
	})
}

func benchOpenT(t *testing.T) *Traffic {
	t.Helper()
	tr, err := Open(t.TempDir(), freeAddrT(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func freeAddrT(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func benchStartProxyT(t *testing.T) (*Traffic, string) {
	t.Helper()
	addr := freeAddrT(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() {
		_ = tr.proxy.Close()
		_ = tr.Close()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("proxy did not listen")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return tr, "http://" + addr
}

func newBenchTargetT(t *testing.T, size int) *httptest.Server {
	t.Helper()
	body := jsonBody(size)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.WriteHeader(200)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func benchClientT(t *testing.T, tr *Traffic, proxyURL string, keepAlive bool) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("no CA")
	}
	u, _ := url.Parse(proxyURL)
	tr2 := &http.Transport{
		Proxy:               http.ProxyURL(u),
		TLSClientConfig:     &tls.Config{RootCAs: pool, InsecureSkipVerify: true},
		MaxIdleConns:        1024,
		MaxIdleConnsPerHost: 256,
		DisableKeepAlives:   !keepAlive,
	}
	t.Cleanup(tr2.CloseIdleConnections)
	return &http.Client{Transport: tr2, Timeout: 30 * time.Second}
}

// BenchmarkImportHAR200 imports a 200-entry HAR: the import holds the traffic
// writer lock for the whole document, so it is also a capture stall.
func BenchmarkImportHAR200(b *testing.B) {
	seed := benchOpen(b)
	u, _ := url.Parse("http://target.example/api/v1/items?id=7")
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
		header: http.Header{"User-Agent": {"nuclei/v3"}}, body: nil}
	rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}},
		body: jsonBody(2 << 10)}
	for i := 0; i < 200; i++ {
		seed.recordViews(rq, rs, nil)
	}
	doc, _, err := seed.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		b.Fatal(err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dst := benchOpen(b)
		if _, err := dst.ImportHAR(raw, HARImportOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

// --- archive / HAR -----------------------------------------------------------

// BenchmarkExportHAR exports 200 recorded exchanges (the user-facing HAR
// download): one body query per exchange plus header parsing and JSON marshal.
func BenchmarkExportHAR(b *testing.B) {
	tr := benchOpen(b)
	u, _ := url.Parse("http://target.example/api/v1/items?id=7")
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
		header: http.Header{"User-Agent": {"nuclei/v3"}, "Accept": {"*/*"}}, body: nil}
	rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}, "Server": {"nginx"}},
		body: jsonBody(2 << 10)}
	for i := 0; i < 200; i++ {
		tr.recordViews(rq, rs, nil)
	}
	_, meta, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		b.Fatal(err)
	}
	if meta.Exported != 200 {
		b.Fatalf("exported %d exchanges, want 200", meta.Exported)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkExportHosts exports one host's 200 exchanges (task archive): the
// export issues one extra body query per exchange.
func BenchmarkExportHosts(b *testing.B) {
	tr := benchOpen(b)
	u, _ := url.Parse("http://target.example/api/v1/items?id=7")
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1",
		header: http.Header{"Host": {"target.example"}}, body: nil}
	rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}},
		body: jsonBody(2 << 10)}
	for i := 0; i < 200; i++ {
		tr.recordViews(rq, rs, nil)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dir := b.TempDir()
		if _, err := tr.ExportHosts([]string{"target.example"}, dir); err != nil {
			b.Fatal(err)
		}
	}
}

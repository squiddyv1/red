package traffic

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/lqqyt2423/go-mitmproxy/cert"
)

// The MITM CA private key is the server's alone; the CA certificate stays readable
// for the agents' tools. Checked on first creation and on a restart that finds a
// key an older version left world-readable.
func TestOpenRestrictsCAKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "_ca", "mitmproxy-ca.pem")
	check := func(stage string) {
		t.Helper()
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cert := tr.CACertPath()
		tr.Close()
		ki, err := os.Stat(key)
		if err != nil {
			t.Fatal(err)
		}
		if ki.Mode().Perm() != 0o600 {
			t.Errorf("%s: CA key mode %o, want 600", stage, ki.Mode().Perm())
		}
		ci, err := os.Stat(cert)
		if err != nil {
			t.Fatal(err)
		}
		if ci.Mode().Perm()&0o004 == 0 {
			t.Errorf("%s: CA certificate mode %o must stay world-readable", stage, ci.Mode().Perm())
		}
	}
	check("created")
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	check("reopened")
}

// writeMainCA writes a CA exactly as main's code did: go-mitmproxy's own
// cert.NewSelfSignCA in _ca, key 0644. An upgrade must keep loading it, or every
// client would have to trust a new CA.
func writeMainCA(t *testing.T, dir string) (keyPath, certPath string, key, certPEM []byte) {
	t.Helper()
	caDir := filepath.Join(dir, "_ca")
	if _, err := cert.NewSelfSignCA(caDir); err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(caDir, "mitmproxy-ca.pem")
	certPath = filepath.Join(caDir, "mitmproxy-ca-cert.pem")
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err = os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	return keyPath, certPath, key, certPEM
}

func TestOpenLoadsCAWrittenByMain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits")
	}
	dir := t.TempDir()
	keyPath, certPath, keyBefore, certBefore := writeMainCA(t, dir)
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open with a CA written by main: %v", err)
	}
	tr.Close()
	keyAfter, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("Open replaced the existing CA key: an operator would have to re-trust a new CA")
	}
	certAfter, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certBefore, certAfter) {
		t.Fatal("Open rewrote the existing CA certificate")
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("CA key mode %o, want 600", fi.Mode().Perm())
	}
}

func TestOpenRefusesSymlinkedCAFileBeforeCreating(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "planted.pem")
	if err := os.Symlink(outside, filepath.Join(dir, "_ca", "mitmproxy-ca.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, "127.0.0.1:0"); err == nil {
		t.Fatal("Open accepted a symlinked CA key")
	}
	if _, err := os.Lstat(outside); !os.IsNotExist(err) {
		t.Fatalf("Open created the symlink target %s: %v", outside, err)
	}
}

func TestOpenRefusesSymlinkedCADir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "ca")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "_ca")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, "127.0.0.1:0"); err == nil {
		t.Fatal("Open accepted a symlinked _ca")
	}
	if _, err := os.Lstat(filepath.Join(outside, "mitmproxy-ca.pem")); !os.IsNotExist(err) {
		t.Fatalf("Open wrote a CA through the symlink: %v", err)
	}
}

func TestOpenRefusesHardLinkedCAKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hard links")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A valid CA, so only the link count can refuse it.
	src := t.TempDir()
	_, _, key, _ := writeMainCA(t, src)
	victim := filepath.Join(t.TempDir(), "victim.pem")
	if err := os.WriteFile(victim, key, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(dir, "_ca", "mitmproxy-ca.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, "127.0.0.1:0"); err == nil {
		t.Fatal("Open accepted a hard-linked CA key")
	}
	fi, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("the hard-linked file was chmodded to %o through the key", fi.Mode().Perm())
	}
}

func TestLoadCASignsWithTheCAWrittenByMain(t *testing.T) {
	dir := t.TempDir()
	_, _, _, certPEM := writeMainCA(t, dir)
	ca, err := loadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := ca.GetCert("example.test")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(tc.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "example.test", Roots: roots}); err != nil {
		t.Fatalf("leaf does not chain to the CA operators already trust: %v", err)
	}
}

// A leaf served by the running proxy must chain to the CA already on disk (the
// one operators trust) and carry its own ECDSA key: the CA's RSA key signs it,
// but the per-connection TLS handshake signs with the leaf key.
func TestServedLeafChainsToDiskCAWithECDSAKey(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	certPEM, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("no CA in", tr.CACertPath())
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	// ServerName fixes the SNI the proxy mints the leaf for; the root pool is the
	// on-disk CA, so a chain mismatch fails the request itself.
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(u),
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "leaf.test"},
	}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request through the MITM proxy did not verify against the on-disk CA: %v", err)
	}
	defer resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("no leaf certificate served")
	}
	leaf := resp.TLS.PeerCertificates[0]
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("served leaf key is %T, want ECDSA", leaf.PublicKey)
	}
	if leaf.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("served leaf algorithm is %v, want ECDSA", leaf.PublicKeyAlgorithm)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "leaf.test", Roots: roots}); err != nil {
		t.Fatalf("served leaf does not chain to the on-disk CA: %v", err)
	}
}

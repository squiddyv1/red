//go:build linux

package agent

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Through the file tool identity the kernel refuses a root-only file, while the
// server process itself still reads it. Skips when the test is not root.
func TestFileToolIdentityDeniesRootOnlyFileAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the file tool identity is another uid")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(secret, []byte("synthetic secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	SetFileToolIdentity(&FileToolIdentity{UID: 10001, GID: 10001})
	t.Cleanup(func() { SetFileToolIdentity(nil) })
	var readErr error
	if err := RunAsFileToolIdentity(func() { _, readErr = os.ReadFile(secret) }); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(readErr, fs.ErrPermission) {
		t.Fatalf("read with the file tool identity: %v, want permission denied", readErr)
	}
	if _, err := os.ReadFile(secret); err != nil {
		t.Fatalf("the server itself must still read the file: %v", err)
	}
}

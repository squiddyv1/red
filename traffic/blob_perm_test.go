package traffic

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Blobs written by an earlier version were 0644 in a 0755 tree; Open must
// tighten the whole existing store on startup.
func TestOpenTightensExistingBlobPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not enforced on Windows")
	}
	dir := t.TempDir()
	blobsRoot := filepath.Join(dir, "_blobs")
	shaDir := filepath.Join(blobsRoot, "sha256")
	bucket := filepath.Join(shaDir, "ab")
	if err := os.MkdirAll(bucket, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{blobsRoot, shaDir, bucket} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	blob := filepath.Join(bucket, "abcdef.bin")
	if err := os.WriteFile(blob, []byte("secret-body"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blob, 0o644); err != nil {
		t.Fatal(err)
	}

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	for _, d := range []string{blobsRoot, shaDir, bucket} {
		info, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode %o, want 0700", d, info.Mode().Perm())
		}
	}
	info, err := os.Stat(blob)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode %o, want 0600", blob, info.Mode().Perm())
	}
}

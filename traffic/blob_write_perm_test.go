package traffic

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// New spilled bodies are owner-only: 0600 in a 0700 bucket. The startup sweep
// covers the existing store; this pins the write path so new captures never
// reopen the gap.
func TestSpillWritesOwnerOnlyBlobs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not enforced on Windows")
	}
	dir := t.TempDir()
	tr := &Traffic{dir: dir}
	body := []byte(strings.Repeat("secret capture body ", maxInlineBody/20+1))
	sb := tr.spill(body, "text/plain")
	if sb.hash == "" {
		t.Fatal("spill did not write a blob")
	}
	blobDir := filepath.Join(dir, "_blobs", "sha256", sb.hash[:2])
	blobPath := filepath.Join(blobDir, sb.hash+".bin")

	info, err := os.Stat(blobDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("%s mode %o, want 0700", blobDir, got)
	}
	info, err = os.Stat(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("%s mode %o, want 0600", blobPath, got)
	}
}

// A blob an earlier version wrote 0644 is tightened when spill sees it again.
func TestSpillTightensExistingBlob(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not enforced on Windows")
	}
	dir := t.TempDir()
	tr := &Traffic{dir: dir}
	body := []byte(strings.Repeat("secret capture body ", maxInlineBody/20+1))
	sb := tr.spill(body, "text/plain")
	if sb.hash == "" {
		t.Fatal("spill did not write a blob")
	}
	blobDir := filepath.Join(dir, "_blobs", "sha256", sb.hash[:2])
	blobPath := filepath.Join(blobDir, sb.hash+".bin")
	if err := os.Chmod(blobPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blobDir, 0o755); err != nil {
		t.Fatal(err)
	}

	tr.spill(body, "text/plain")

	for path, want := range map[string]os.FileMode{blobDir: 0o700, blobPath: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s mode %o, want %o", path, got, want)
		}
	}
}

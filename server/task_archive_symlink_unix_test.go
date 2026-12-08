//go:build unix

package server

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

const archiveOutsideSecret = "root-only secret outside the payload"

// sameSizeAsSecret returns a filler as long as archiveOutsideSecret, so the tar
// header taken from the listed file still matches bytes read through a swap.
func sameSizeAsSecret(fill string) string {
	return strings.Repeat(fill, len(archiveOutsideSecret))
}

func archiveSymlinkFixture(t *testing.T) (payload, outside string) {
	t.Helper()
	base := t.TempDir()
	payload = filepath.Join(base, "payload")
	outside = filepath.Join(base, "keys")
	for path, body := range map[string]string{
		filepath.Join(payload, "main", "zzz", "a_big"):   "earlier sibling",
		filepath.Join(payload, "main", "zzz", "jwt.key"): sameSizeAsSecret("d"),
		filepath.Join(outside, "jwt.key"):                archiveOutsideSecret,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return payload, outside
}

func swapBeforeOpen(t *testing.T, at string, swap func() error) {
	t.Helper()
	taskArchiveBeforeOpenHook = func(name string) {
		if name != at {
			return
		}
		taskArchiveBeforeOpenHook = nil
		if err := swap(); err != nil {
			t.Errorf("swap: %v", err)
		}
	}
	t.Cleanup(func() { taskArchiveBeforeOpenHook = nil })
}

func readArchiveEntries(t *testing.T, path string) map[string]string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	decoder, err := zstd.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	entries := map[string]string{}
	tr := tar.NewReader(decoder)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return entries
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		entries[header.Name] = string(body)
	}
}

func packSwapped(t *testing.T, payload string, unexpected string) {
	t.Helper()
	archivePath := filepath.Join(filepath.Dir(payload), "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, _, err := writeTaskArchivePackage(archivePath, payload, snapshot)
	if err != nil {
		t.Logf("refused: %v", err)
		return
	}
	for name, body := range readArchiveEntries(t, archivePath) {
		if strings.Contains(body, unexpected) {
			t.Fatalf("archive entry %s holds %q, read through a swapped path", name, body)
		}
	}
	t.Fatal("the archive was written although a path changed under the packer")
}

func TestTaskArchivePackageDirSwappedForOutsideSymlink(t *testing.T) {
	payload, outside := archiveSymlinkFixture(t)
	dir := filepath.Join(payload, "main", "zzz")
	swapBeforeOpen(t, "main/zzz/jwt.key", func() error {
		if err := os.Rename(dir, dir+".original"); err != nil {
			return err
		}
		return os.Symlink(outside, dir)
	})
	packSwapped(t, payload, archiveOutsideSecret)
}

func TestTaskArchivePackageFileSwappedForOutsideSymlink(t *testing.T) {
	payload, outside := archiveSymlinkFixture(t)
	target := filepath.Join(payload, "main", "zzz", "jwt.key")
	swapBeforeOpen(t, "main/zzz/jwt.key", func() error {
		if err := os.Remove(target); err != nil {
			return err
		}
		return os.Symlink(filepath.Join(outside, "jwt.key"), target)
	})
	packSwapped(t, payload, archiveOutsideSecret)
}

func TestTaskArchivePackageDirSwappedForDotDotSymlink(t *testing.T) {
	payload, _ := archiveSymlinkFixture(t)
	dir := filepath.Join(payload, "main", "zzz")
	swapBeforeOpen(t, "main/zzz/jwt.key", func() error {
		if err := os.Rename(dir, dir+".original"); err != nil {
			return err
		}
		return os.Symlink("../../keys", dir)
	})
	packSwapped(t, payload, archiveOutsideSecret)
}

// A directory swapped for a symlink before the walk descends into it: the
// same-file check cannot catch this, because the children are listed and opened
// through the same link.
func TestTaskArchivePackageDirSwappedBeforeDescent(t *testing.T) {
	for name, link := range map[string]string{"outside": "", "dotdot": "../../keys"} {
		t.Run(name, func(t *testing.T) {
			payload, outside := archiveSymlinkFixture(t)
			if err := os.WriteFile(filepath.Join(payload, "main", "a_first"), []byte("earlier file"), 0o600); err != nil {
				t.Fatal(err)
			}
			target := link
			if target == "" {
				target = outside
			}
			dir := filepath.Join(payload, "main", "zzz")
			swapBeforeOpen(t, "main/a_first", func() error {
				if err := os.Rename(dir, dir+".original"); err != nil {
					return err
				}
				return os.Symlink(target, dir)
			})
			packSwapped(t, payload, archiveOutsideSecret)
		})
	}
}

func TestTaskArchivePackageDirSwappedForInsideSymlink(t *testing.T) {
	payload, _ := archiveSymlinkFixture(t)
	other := filepath.Join(payload, "main", "other")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "jwt.key"), []byte(sameSizeAsSecret("o")), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(payload, "main", "zzz")
	swapBeforeOpen(t, "main/zzz/jwt.key", func() error {
		if err := os.Rename(dir, dir+".original"); err != nil {
			return err
		}
		return os.Symlink("other", dir)
	})
	archivePath := filepath.Join(filepath.Dir(payload), "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, _, err := writeTaskArchivePackage(archivePath, payload, snapshot)
	if err == nil {
		got := readArchiveEntries(t, archivePath)["main/zzz/jwt.key"]
		t.Fatalf("archive written with main/zzz/jwt.key = %q after the directory was swapped", got)
	}
	t.Logf("refused: %v", err)
}

func TestTaskArchivePackageSkipsOutsideSymlinks(t *testing.T) {
	payload, outside := archiveSymlinkFixture(t)
	if err := os.Symlink(filepath.Join(outside, "jwt.key"), filepath.Join(payload, "main", "key-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(payload, "main", "keys-link")); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(filepath.Dir(payload), "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	if _, _, _, err := writeTaskArchivePackage(archivePath, payload, snapshot); err != nil {
		t.Fatalf("archive should skip symlinks, not fail: %v", err)
	}
	entries := readArchiveEntries(t, archivePath)
	for name, body := range entries {
		if strings.Contains(body, archiveOutsideSecret) || strings.HasPrefix(name, "main/key") {
			t.Fatalf("outside symlink packed as %s = %q", name, body)
		}
	}
	if entries["main/zzz/jwt.key"] != sameSizeAsSecret("d") {
		t.Fatalf("regular file not packed: %q", entries["main/zzz/jwt.key"])
	}
}

// Run trees can hold non-UTF-8 names (tool output, extracted target data), and
// refusing them would make the task impossible to archive.
func TestTaskArchivePackageKeepsNonUTF8Names(t *testing.T) {
	payload, _ := archiveSymlinkFixture(t)
	dir := filepath.Join(payload, "main", "\xfe-dir")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(payload, "main", "\xff\xfe.txt"), filepath.Join(dir, "inner.txt")} {
		if err := os.WriteFile(path, []byte("body"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	archivePath := filepath.Join(filepath.Dir(payload), "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	if _, _, _, err := writeTaskArchivePackage(archivePath, payload, snapshot); err != nil {
		t.Fatalf("archive with non-UTF-8 names failed: %v", err)
	}
	entries := readArchiveEntries(t, archivePath)
	for _, name := range []string{"main/\xff\xfe.txt", "main/\xfe-dir/inner.txt"} {
		if entries[name] != "body" {
			t.Fatalf("entry %q = %q, want body", name, entries[name])
		}
	}
}

func TestTaskArchiveExtractRefusesLinksAndNestedTraversal(t *testing.T) {
	type entry struct {
		header tar.Header
		body   string
	}
	reg := func(name string) entry {
		return entry{tar.Header{Name: name, Mode: 0o600, Size: 5, Typeflag: tar.TypeReg}, "pwned"}
	}
	cases := map[string][]entry{
		"symlink then write through it": {
			{header: tar.Header{Name: "link", Linkname: "OUTSIDE", Typeflag: tar.TypeSymlink, Mode: 0o777}},
			reg("link/pwned"),
		},
		"hard link then write through it": {
			{header: tar.Header{Name: "link", Linkname: "OUTSIDE/pwned", Typeflag: tar.TypeLink, Mode: 0o600}},
			reg("link"),
		},
		"nested dotdot":          {reg("a/../../pwned")},
		"deep nested dotdot":     {reg("a/b/../../../pwned")},
		"dotdot after directory": {{header: tar.Header{Name: "a/", Typeflag: tar.TypeDir, Mode: 0o700}}, reg("a/../../pwned")},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			outside := filepath.Join(base, "outside")
			if err := os.MkdirAll(outside, 0o755); err != nil {
				t.Fatal(err)
			}
			var compressed bytes.Buffer
			encoder, err := zstd.NewWriter(&compressed)
			if err != nil {
				t.Fatal(err)
			}
			tw := tar.NewWriter(encoder)
			for _, e := range entries {
				header := e.header
				header.Linkname = strings.ReplaceAll(header.Linkname, "OUTSIDE", outside)
				if err := tw.WriteHeader(&header); err != nil {
					t.Fatal(err)
				}
				if e.body != "" {
					if _, err := tw.Write([]byte(e.body)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := encoder.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(base, "malicious.tar.zst")
			if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(base, "restore", "dest")
			if err := extractTaskArchivePackage(path, "", destination); err == nil {
				t.Fatal("unsafe archive was accepted")
			}
			for _, escaped := range []string{
				filepath.Join(outside, "pwned"),
				filepath.Join(base, "restore", "pwned"),
				filepath.Join(base, "pwned"),
			} {
				if _, err := os.Lstat(escaped); !os.IsNotExist(err) {
					t.Fatalf("extraction wrote %s: %v", escaped, err)
				}
			}
			for _, name := range []string{"link", filepath.Join("a", "link")} {
				if _, err := os.Lstat(filepath.Join(destination, name)); !os.IsNotExist(err) {
					t.Fatalf("extraction created a link entry: %v", err)
				}
			}
		})
	}
}

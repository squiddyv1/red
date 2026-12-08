//go:build unix

package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mkModeDir creates dir with exactly mode (the umask does not apply).
func mkModeDir(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
}

// writeMode writes a file and forces its exact mode.
func writeMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func wantMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Errorf("%s mode %o, want %o", path, got, want)
	}
}

// Every directory under transcripts and noa keeps at most 0700 and every file
// at most 0600; a narrower mode is never widened; a missing noa is created 0700.
func TestLockDownPrivateDataDirsNarrowsTree(t *testing.T) {
	dir := t.TempDir()
	tr := filepath.Join(dir, "transcripts")
	mkModeDir(t, filepath.Join(tr, "exp1-main"), 0o755)
	mkModeDir(t, tr, 0o755)
	writeMode(t, filepath.Join(tr, "exp1-worker.jsonl"), 0o644)
	writeMode(t, filepath.Join(tr, "exp1-main", "part.jsonl"), 0o664)
	writeMode(t, filepath.Join(tr, "script.sh"), 0o755)
	writeMode(t, filepath.Join(tr, "read-only.jsonl"), 0o400)
	mkModeDir(t, filepath.Join(tr, "narrow"), 0o500)

	if err := LockDownPrivateDataDirs(dir); err != nil {
		t.Fatal(err)
	}
	wantMode(t, tr, 0o700)
	wantMode(t, filepath.Join(tr, "exp1-main"), 0o700)
	wantMode(t, filepath.Join(tr, "exp1-worker.jsonl"), 0o600)
	wantMode(t, filepath.Join(tr, "exp1-main", "part.jsonl"), 0o600)
	wantMode(t, filepath.Join(tr, "script.sh"), 0o600)
	wantMode(t, filepath.Join(tr, "read-only.jsonl"), 0o400)
	wantMode(t, filepath.Join(tr, "narrow"), 0o500)
	wantMode(t, filepath.Join(dir, "noa"), 0o700)
	// A second start finds nothing to change.
	if err := LockDownPrivateDataDirs(dir); err != nil {
		t.Fatal(err)
	}
}

// A symlink or a hard link never leads the chmod outside the tree: transcripts
// or noa replaced by a symlink is refused, and so is a symlinked file, a
// symlinked subdirectory or a hard-linked file inside; the outside modes stay
// as they were, and the rest of the tree is still narrowed.
func TestLockDownPrivateDataDirsRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	outDir := filepath.Join(outside, "dir")
	mkModeDir(t, outDir, 0o755)
	writeMode(t, filepath.Join(outDir, "secret.jsonl"), 0o644)
	outFile := filepath.Join(outside, "file.jsonl")
	writeMode(t, outFile, 0o644)
	outLinked := filepath.Join(outside, "linked.jsonl")
	writeMode(t, outLinked, 0o644)

	// transcripts itself is a symlink to an outside directory.
	if err := os.Symlink(outDir, filepath.Join(dir, "transcripts")); err != nil {
		t.Fatal(err)
	}
	// noa is real; inside it a symlinked file, a symlinked subdirectory, a
	// hard-linked file and an ordinary file.
	noa := filepath.Join(dir, "noa")
	mkModeDir(t, noa, 0o755)
	if err := os.Symlink(outFile, filepath.Join(noa, "link.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outDir, filepath.Join(noa, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outLinked, filepath.Join(noa, "hard.jsonl")); err != nil {
		t.Fatal(err)
	}
	writeMode(t, filepath.Join(noa, "own.jsonl"), 0o644)

	err := LockDownPrivateDataDirs(dir)
	if err == nil {
		t.Fatal("links were accepted")
	}
	for _, want := range []string{"transcripts is not a directory", "link.jsonl is not a regular file or a directory", "linkdir is not a regular file or a directory", "hard.jsonl is hard-linked"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	wantMode(t, outDir, 0o755)
	wantMode(t, filepath.Join(outDir, "secret.jsonl"), 0o644)
	wantMode(t, outFile, 0o644)
	wantMode(t, outLinked, 0o644)
	wantMode(t, noa, 0o700)
	wantMode(t, filepath.Join(noa, "own.jsonl"), 0o600)
	if fi, err := os.Lstat(filepath.Join(dir, "transcripts")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the transcripts symlink was replaced: %v %v", fi, err)
	}
}

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The ingesters open a file the agent names, from the server process, which is
// root in the image. Every open is anchored on the run's working directory with
// os.Root: a path with "..", an absolute path outside it, any symlink component
// (even one that stays inside), a hard-linked file, a non-regular file and a
// working directory that is not strictly below the data directory are refused.

var (
	errNotRegular = errors.New("not a regular file")
	errHardLinked = errors.New("the file has other hard links, which can lead outside the working directory")
)

// scanMaxFileBytes caps the scanner output file read by ingest_scan_output.
const scanMaxFileBytes = 256 << 20

// openScanOutputInBase opens path for ingest_scan_output. When the worker did
// not provide a data directory, only the working directory itself anchors the
// open; otherwise the working directory must be strictly below base.
func openScanOutputInBase(base, dir, path string) (*os.File, error) {
	if strings.TrimSpace(base) == "" {
		return openScanOutput(dir, path)
	}
	if err := validateRunDir(base, dir); err != nil {
		return nil, err
	}
	return openScanOutput(dir, path)
}

// openScanOutput opens path inside root, refusing anything that leaves it.
func openScanOutput(root, path string) (*os.File, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("no working directory for this run: the output file cannot be located")
	}
	return openOutputUnder(root, path, scanMaxFileBytes)
}

// openBbotOutput opens the bbot output file p through the run's working
// directory dir under base. It fails closed without a data directory or a
// working directory.
func openBbotOutput(base, dir, p string) (*os.File, error) {
	if strings.TrimSpace(base) == "" {
		return nil, errors.New("no data directory for this run")
	}
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("no working directory for this run")
	}
	if err := validateRunDir(base, dir); err != nil {
		return nil, err
	}
	return openOutputUnder(dir, p, 0)
}

// validateRunDir requires dir to be strictly below base and free of symlinks,
// so a run directory the agent's shell replaced with a link cannot move the
// open out of the data tree.
func validateRunDir(base, dir string) error {
	absBase, err := filepath.Abs(base)
	if err != nil {
		return err
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absBase, absDir)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return errors.New("the working directory is not inside the data directory")
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	want := filepath.Join(realBase, rel)
	if got, err := filepath.EvalSymlinks(absDir); err != nil || got != want {
		return errors.New("the working directory path contains a symlink")
	}
	return nil
}

// openOutputUnder opens path, confined to the real path of rootDir, through an
// os.Root. A non-positive maxBytes skips the size cap.
func openOutputUnder(rootDir, path string, maxBytes int64) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("path is required")
	}
	for _, el := range strings.Split(filepath.ToSlash(path), "/") {
		if el == ".." {
			return nil, errors.New("path must not contain ..")
		}
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("working directory: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("working directory: %w", err)
	}
	rel := path
	if filepath.IsAbs(rel) {
		r, err := filepath.Rel(realRoot, filepath.Clean(rel))
		if err != nil || !filepath.IsLocal(r) {
			return nil, errors.New("path resolves outside the working directory " + rootDir)
		}
		rel = r
	} else {
		rel = filepath.Clean(rel)
	}
	if !filepath.IsLocal(rel) {
		return nil, errors.New("path resolves outside the working directory " + rootDir)
	}
	if rel == "." {
		return nil, errNotRegular
	}

	root, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil, fmt.Errorf("working directory: %w", err)
	}
	defer root.Close()

	// Refuse a symlink in any component (internal symlinks included) and a
	// final component that is not a regular file.
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	for i, part := range parts {
		if i == 0 {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			return nil, errors.New("path not found under the working directory")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("symlinks are not allowed")
		}
		if i == len(parts)-1 && !fi.Mode().IsRegular() {
			return nil, errNotRegular
		}
	}

	f, err := root.Open(rel)
	if err != nil {
		return nil, errors.New("path cannot be opened")
	}
	if err := checkOpenedOutput(f, maxBytes); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// checkOpenedOutput revalidates the opened file: the path gate already refused
// non-regular files and symlinks, but a hard link made in the working directory
// to a file outside it would still be read with the server's rights.
func checkOpenedOutput(f *os.File, maxBytes int64) error {
	st, err := f.Stat()
	switch {
	case err != nil || !st.Mode().IsRegular():
		return errNotRegular
	case extraHardLinks(st):
		return errHardLinked
	case maxBytes > 0 && st.Size() > maxBytes:
		return fmt.Errorf("file is %d bytes, over the %d byte cap", st.Size(), maxBytes)
	}
	return nil
}

//go:build unix

package traffic

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// RestrictCAKey sets the MITM CA private key root/dirs.../mitmproxy-ca.pem to
// 0600. The server runs as root, so a path-based chmod would follow a symlink in
// any component, or change the inode a hard link shares with a file elsewhere.
// Every directory must be a real directory and every check is made on what was
// opened, since os.Root resolves a symlink that stays under the root even with
// O_NOFOLLOW.
//
// The key is never chmodded in place: one not yet at 0600 is replaced by a copy
// this process creates (replaceFile). An unlink in progress drops the link count
// before the name goes, so a descriptor can pass every check while pointing at a
// hard-linked file outside; whatever the descriptor is, no existing file's mode
// changes. A missing directory or key wraps fs.ErrNotExist.
func RestrictCAKey(root *os.Root, dirs ...string) error {
	r := root
	for i, d := range dirs {
		sub, err := openRealDir(r, d, filepath.Join(dirs[:i+1]...))
		if err != nil {
			return err
		}
		defer sub.Close()
		r = sub
	}
	return restrictFile(r, caKeyName, filepath.Join(filepath.Join(dirs...), caKeyName), 0o600)
}

// restrictFile sets r/file to perm with the checks RestrictCAKey describes.
func restrictFile(r *os.Root, file, shown string, perm os.FileMode) error {
	want, err := r.Lstat(file)
	if err != nil {
		return err
	}
	if err := singleLinkRegular(shown, want); err != nil {
		return err
	}
	// O_NONBLOCK: a FIFO swapped in after the Lstat must not block the open; the
	// Stat below refuses it.
	f, err := r.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(want, fi) {
		return fmt.Errorf("%s changed while it was opened", shown)
	}
	if err := singleLinkRegular(shown, fi); err != nil {
		return err
	}
	after, err := r.Lstat(file)
	if err != nil {
		return err
	}
	if !os.SameFile(fi, after) {
		return fmt.Errorf("%s changed while it was opened", shown)
	}
	if err := singleLinkRegular(shown, after); err != nil {
		return err
	}
	if fi.Mode().Perm() == perm {
		return nil
	}
	return replaceFile(r, file, f, fi, perm)
}

// replaceFile puts a copy of f, at mode perm and with fi's owner, in place of
// r/file. The copy is a new file this process creates (O_EXCL), so changing its
// owner and mode touches no other file; the rename replaces the name only, never
// the file a hard link would share.
func replaceFile(r *os.Root, file string, f *os.File, fi os.FileInfo, perm os.FileMode) (err error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tmp := "." + file + "." + hex.EncodeToString(b[:]) + ".tmp"
	nf, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			nf.Close()
			r.Remove(tmp)
		}
	}()
	st := fi.Sys().(*syscall.Stat_t) // singleLinkRegular checked it
	if err = nf.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	if err = nf.Chmod(perm); err != nil {
		return err
	}
	if _, err = io.Copy(nf, f); err != nil {
		return err
	}
	if err = nf.Sync(); err != nil {
		return err
	}
	if err = nf.Close(); err != nil {
		return err
	}
	return r.Rename(tmp, file)
}

// singleLinkRegular refuses anything but a regular file with a single link: a
// hard link shares its inode, and so its mode, with a file elsewhere.
func singleLinkRegular(name string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (%s)", name, fi.Mode().Type())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no link count", name)
	}
	if st.Nlink != 1 {
		return fmt.Errorf("%s has %d links: a hard link shares its mode with another file", name, st.Nlink)
	}
	return nil
}

// RestrictFile sets root/name to perm with the checks above: a regular file with
// a single link, never followed, never chmodded in place.
func RestrictFile(root *os.Root, name string, perm os.FileMode) error {
	return restrictFile(root, name, name, perm)
}

// OpenRealDir opens parent/name as a root if name is a real directory, checked on
// the directory opened.
func OpenRealDir(parent *os.Root, name string) (*os.Root, error) {
	return openRealDir(parent, name, name)
}

func openRealDir(parent *os.Root, name, shown string) (*os.Root, error) {
	want, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !want.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (%s)", shown, want.Mode().Type())
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	got, err := sub.Stat(".")
	if err != nil {
		sub.Close()
		return nil, err
	}
	if !os.SameFile(want, got) {
		sub.Close()
		return nil, fmt.Errorf("%s changed while it was opened", shown)
	}
	return sub, nil
}

// openDataDir opens dir as a root if it is a real directory: os.OpenRoot follows
// a symlink, so the directory opened is checked against the Lstat.
func openDataDir(dir string) (*os.Root, error) {
	want, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !want.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (%s)", dir, want.Mode().Type())
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	got, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	if !os.SameFile(want, got) {
		root.Close()
		return nil, fmt.Errorf("%s changed while it was opened", dir)
	}
	return root, nil
}

// caFiles are the CA files under _ca (loadCA).
var caFiles = []string{caKeyName, caCertName, caCerName}

// checkCATree refuses, before anything is created, a traffic directory whose
// writes Open could be led out of dir: dir and dir/_ca must each be absent or a
// real directory, and each CA file absent or a regular single-link file. It only
// looks: nothing is created or changed.
func checkCATree(dir string) error {
	root, err := openDataDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	ca, err := openRealDir(root, "_ca", filepath.Join(dir, "_ca"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer ca.Close()
	for _, f := range caFiles {
		fi, err := ca.Lstat(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := singleLinkRegular(filepath.Join(dir, "_ca", f), fi); err != nil {
			return err
		}
	}
	return nil
}

// noFollow is added to the flags of the CA files' O_EXCL create (createFile).
const noFollow = syscall.O_NOFOLLOW

// openCADir opens dir/_ca as a root, each directory checked as openDataDir does.
func openCADir(dir string) (*os.Root, error) {
	root, err := openDataDir(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openRealDir(root, "_ca", filepath.Join(dir, "_ca"))
}

// readCAKey reads the CA key under the _ca root, requiring the single-link regular
// file it checked: go-mitmproxy's load() followed a symlink here.
func readCAKey(ca *os.Root) ([]byte, error) {
	want, err := ca.Lstat(caKeyName)
	if err != nil {
		return nil, err
	}
	if err := singleLinkRegular(caKeyName, want); err != nil {
		return nil, err
	}
	f, err := ca.OpenFile(caKeyName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(want, fi) {
		return nil, fmt.Errorf("%s changed while it was opened", caKeyName)
	}
	return io.ReadAll(f)
}

func restrictCAKey(dir string) error {
	root, err := openDataDir(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return RestrictCAKey(root, "_ca")
}

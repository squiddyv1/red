//go:build unix

package server

import (
	"log"
	"os"
	"syscall"
)

// ownByRoot makes root the owner of a secret file that another user owns, when the
// server runs as root. A non-root server cannot chown, and does not need to: the
// file belongs to the account the server runs as.
func ownByRoot(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}
	if err := os.Chown(path, 0, -1); err != nil {
		return err
	}
	log.Printf("[exec] %s was owned by uid %d; it is now owned by root", path, st.Uid)
	return nil
}

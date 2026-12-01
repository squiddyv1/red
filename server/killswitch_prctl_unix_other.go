//go:build unix && !linux

package server

// enableLocalKillSubreaper is Linux-only: PR_SET_CHILD_SUBREAPER has no
// meaning on the other unix targets, and syscall.SYS_PRCTL does not exist
// there (upstream c721a4b8).
func enableLocalKillSubreaper() {}

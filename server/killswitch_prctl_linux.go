//go:build linux

package server

import (
	"sync"
	"syscall"
)

var subreaperOnce sync.Once

// enableLocalKillSubreaper marks the panel process as a Linux child subreaper
// (PR_SET_CHILD_SUBREAPER) so orphaned descendants created via setsid, nohup, or
// a double fork are reparented to this process instead of PID 1 and stay visible
// to the /proc scan on pause/delete.
//
// The prctl syscall only exists on Linux; the other unix targets keep the no-op
// in killswitch_prctl_unix_other.go so darwin builds keep working (upstream
// c721a4b8).
func enableLocalKillSubreaper() {
	subreaperOnce.Do(func() {
		const prSetChildSubreaper = 36
		_, _, _ = syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0)
	})
}

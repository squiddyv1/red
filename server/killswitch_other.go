//go:build !unix

package server

// enableLocalKillSubreaper and KillLocalTaskProcesses have no local /proc tree
// to scan off unix, so pause/delete behave as before on those targets.
func enableLocalKillSubreaper() {}

func KillLocalTaskProcesses(_ string) error { return nil }

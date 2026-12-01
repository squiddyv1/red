//go:build !unix

package server

// ownByRoot does nothing: this platform has no uid to change the owner to.
func ownByRoot(path string) error { return nil }

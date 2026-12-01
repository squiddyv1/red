//go:build !unix

package agent

import "io/fs"

// extraHardLinks: the link count is not available here.
func extraHardLinks(fs.FileInfo) bool { return false }

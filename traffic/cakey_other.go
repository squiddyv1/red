//go:build !unix

package traffic

import (
	"os"
	"path/filepath"
)

// restrictCAKey restricts the CA key off unix, where there are no mode bits and
// no executor identity to protect it from (the isolation self-test fails there),
// so it stays a plain chmod.
func restrictCAKey(dir string) error {
	return os.Chmod(filepath.Join(dir, "_ca", "mitmproxy-ca.pem"), 0o600)
}

func checkCATree(dir string) error {
	return nil
}

// noFollow: off unix the CA files' O_EXCL create (createFile) relies on os.Root
// alone.
const noFollow = 0

func openCADir(dir string) (*os.Root, error) {
	return os.OpenRoot(filepath.Join(dir, "_ca"))
}

func readCAKey(ca *os.Root) ([]byte, error) {
	return ca.ReadFile(caKeyName)
}

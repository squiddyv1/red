package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

// Key and config permissions. The key files (jwt.key, secret.key) sign sessions and
// seal every database secret; config.json can carry the database DSN. An agent
// process that can read them holds the server's secrets, and one that can write a
// key file can plant its own for the next start. PrepareSecretPermissions narrows
// both to owner-only 0600, and on a root server also makes root their owner: mode
// 0600 alone leaves the file readable by a non-root owner, which could be an agent
// process (a file created under a uid an operator shares with the host, or a
// leftover from before).
//
// The directories that hold them (key dir, config dir, data dir) need the executor
// identity to be enforced fully: a same-uid agent can still replace an entry in a
// directory it can write. That part belongs to the executor identity work.

// PrepareSecretPermissions restricts the key files in keyDir and the config file at
// configPath. A missing file is fine; an empty path is skipped.
func PrepareSecretPermissions(keyDir, configPath string) error {
	if err := restrictSecretFile(configPath, "config"); err != nil {
		return err
	}
	if keyDir == "" {
		return nil
	}
	for _, name := range []string{"jwt.key", "secret.key"} {
		if err := restrictSecretFile(filepath.Join(keyDir, name), "key"); err != nil {
			return err
		}
	}
	return nil
}

// restrictSecretFile tightens one file to 0600 and, on a root server, makes root its
// owner. kind names the file in the log line.
func restrictSecretFile(path, kind string) error {
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // configured elsewhere, or not created yet
		}
		return err
	}
	if err := ownByRoot(path); err != nil {
		return fmt.Errorf("restrict %s to root: %w", path, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("restrict %s to 0600: %w", path, err)
	}
	log.Printf("[config] %s set to 0600: it holds a server %s secret", path, kind)
	return nil
}

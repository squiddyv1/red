package server

import (
	"os"
	"path/filepath"
	"testing"
)

// PrepareSecretPermissions narrows the key files and the config file to owner-only,
// so an agent process cannot read (or replace) the server's secrets.
func TestPrepareSecretPermissionsTightensFiles(t *testing.T) {
	keyDir := t.TempDir()
	configPath := filepath.Join(t.TempDir(), "config.json")
	paths := []string{
		filepath.Join(keyDir, "jwt.key"),
		filepath.Join(keyDir, "secret.key"),
		configPath,
	}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("secret"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := PrepareSecretPermissions(keyDir, configPath); err != nil {
		t.Fatalf("PrepareSecretPermissions: %v", err)
	}
	for _, path := range paths {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Errorf("%s mode = %o, want 600", filepath.Base(path), got)
		}
	}
}

// Absent files are fine: the server may be configured by environment or has not
// written its keys yet.
func TestPrepareSecretPermissionsMissingFiles(t *testing.T) {
	keyDir := t.TempDir()
	configPath := filepath.Join(t.TempDir(), "config.json")
	if err := PrepareSecretPermissions(keyDir, configPath); err != nil {
		t.Fatalf("missing files must not fail: %v", err)
	}
	if err := PrepareSecretPermissions("", ""); err != nil {
		t.Fatalf("empty paths must not fail: %v", err)
	}
}

package db

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRotateSecretKeyAtomicallyReencryptsAndInvalidatesSessions rotates in a
// dedicated database: every sealed value moves to the new key and the session
// counter is bumped, in one transaction.
func TestRotateSecretKeyAtomicallyReencryptsAndInvalidatesSessions(t *testing.T) {
	prevBox := activeSecretBox.Load()
	t.Cleanup(func() { activeSecretBox.Store(prevBox) })

	dsn, dbName := scratchDSN(t, "rotate_secrets")
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	defer dropScratchDB(t, dbName)

	keyDir := t.TempDir()
	keyA := make([]byte, 32)
	keyB := make([]byte, 32)
	if _, err := rand.Read(keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(keyB); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, secretKeyFile), []byte(base64.StdEncoding.EncodeToString(keyA)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretKeyEnv, "")
	if err := d.InitSecrets(keyDir); err != nil {
		t.Fatalf("InitSecrets(keyA): %v", err)
	}
	t.Cleanup(func() { activeSecretBox.Store(prevBox) })

	// Secrets across tables and settings, written through the db API.
	task, err := d.CreateTask("rotate-fixture", "verify key rotation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "rotate.example.test", Username: "alice", Password: "super-secret-rotate-pw", Source: "user",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting("global_proxy", "http://u:rotate-proxy-pass@127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateCustomTool(&Tool{Key: "t_rotate_tool", Kind: "command", Exec: []byte(`{"command":"echo rotate-tool-secret"}`)}); err != nil {
		t.Fatal(err)
	}

	var beforeVersion int64
	_ = d.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='auth.password_version')::bigint, 0)`).Scan(&beforeVersion)

	rotated, newVer, err := d.RotateSecretKey(context.Background(), keyA, keyB, true)
	if err != nil {
		t.Fatalf("RotateSecretKey: %v", err)
	}
	if rotated < 3 {
		t.Fatalf("rotated=%d, want >= 3 (credential, proxy setting, tool exec)", rotated)
	}
	if newVer != beforeVersion+1 {
		t.Fatalf("newPwdVersion=%d, want %d", newVer, beforeVersion+1)
	}

	// The old key must no longer open anything (InitSecrets with it fails).
	if err := d.InitSecrets(keyDir); err == nil {
		t.Fatal("InitSecrets with the old key succeeded after rotation; expected failure")
	}

	// The new key opens every secret.
	if err := os.WriteFile(filepath.Join(keyDir, secretKeyFile), []byte(base64.StdEncoding.EncodeToString(keyB)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.InitSecrets(keyDir); err != nil {
		t.Fatalf("InitSecrets(keyB): %v", err)
	}
	creds, err := d.TaskCredentials(task.ID)
	if err != nil || len(creds) != 1 || creds[0].Password != "super-secret-rotate-pw" {
		t.Fatalf("credentials after rotation = %+v err=%v", creds, err)
	}
	proxyVal, ok, err := d.GetSetting("global_proxy")
	if err != nil || !ok || proxyVal != "http://u:rotate-proxy-pass@127.0.0.1:8080" {
		t.Fatalf("global_proxy after rotation = %q ok=%v err=%v", proxyVal, ok, err)
	}
	tool, err := d.GetTool("t_rotate_tool")
	if err != nil || tool == nil || !strings.Contains(string(tool.Exec), "rotate-tool-secret") {
		t.Fatalf("tool exec after rotation = %+v err=%v", tool, err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM tools WHERE key='t_rotate_tool'`) })
}

// A failure inside the rotation transaction must leave every row and the session
// counter as they were: pass a "new key" that cannot be built (wrong length) and
// check nothing moved.
func TestRotateSecretKeyRefusesBadKeys(t *testing.T) {
	dsn, dbName := scratchDSN(t, "rotate_badkey")
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	defer dropScratchDB(t, dbName)
	keyA := make([]byte, 32)
	if _, err := rand.Read(keyA); err != nil {
		t.Fatal(err)
	}
	before, _, _ := d.GetSetting("auth.password_version")
	if _, _, err := d.RotateSecretKey(context.Background(), keyA, []byte("short"), true); err == nil {
		t.Fatal("a key that is not 32 bytes must be refused")
	}
	if after, _, _ := d.GetSetting("auth.password_version"); after != before {
		t.Fatalf("auth.password_version moved on a failed rotation: %q -> %q", before, after)
	}
	// The active box is untouched by a failed rotation.
	if b := activeSecretBox.Load(); b == nil {
		t.Fatal("a failed rotation must not clear the active key")
	}
}

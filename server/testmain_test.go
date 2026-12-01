package server

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// sealHelperEnv marks the re-executed helper process of the sealed-environment
// test (env_seal_test.go). It is defined here so TestMain sees it on every platform.
const sealHelperEnv = "ARTEX_SEAL_TEST_HELPER"

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// The Bash PATH shim and the MCP stdio command shim re-execute this binary as
	// the agent-process entry point (agent_env_unix_test.go). Intercept before any
	// test setup or flag parsing: the shim execs the real program and never returns.
	if (filepath.Base(os.Args[0]) == "bash" && os.Getenv(envExecBash) != "") ||
		(len(os.Args) > 1 && os.Args[1] == agentEnvShimArg) {
		RunAgentEnvShimIfRequested(os.Args)
	}
	// The sealed-environment helper (env_seal_test.go) re-executes this binary to
	// check the kernel environment block. It needs no database, and it must not wait
	// on the advisory lock the parent suite holds.
	if os.Getenv(sealHelperEnv) == "1" {
		os.Exit(m.Run())
	}
	// Own database per package (#80): with separate databases, packages stop
	// contending on shared tables and the advisory lock below stops
	// serializing go test ./... across packages.
	db.SuffixTestDatabase("server")
	// Fixed test key via env, so NewManager's InitSecrets loads it instead of
	// writing a secret.key file into the test working directory.
	os.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}

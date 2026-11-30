package intercept

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestMain gives the intercept package its own database, like the other
// DB-backed packages, and drops it again afterwards: the gate script only knows
// the package suffixes that existed before this suite was added.
func TestMain(m *testing.M) {
	db.SuffixTestDatabase("intercept")
	if os.Getenv("ARTEX_PG_DSN") == "" {
		os.Exit(m.Run())
	}
	os.Exit(runInterceptSuite(m))
}

func runInterceptSuite(m *testing.M) int {
	dsn := os.Getenv("ARTEX_PG_DSN")
	pg, err := db.Open(dsn)
	if err != nil {
		panic(err)
	}
	conn, err := pg.Conn(context.Background())
	if err != nil {
		_ = pg.Close()
		panic(err)
	}
	// Same suite lock as db, agent, server and evidence: package processes then
	// never overlap on the shared PostgreSQL instance.
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(7337741002)`); err != nil {
		_ = conn.Close()
		_ = pg.Close()
		panic(err)
	}
	code := m.Run()
	_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(7337741002)`)
	_ = conn.Close()
	_ = pg.Close()
	dropInterceptDatabase(dsn)
	return code
}

func dropInterceptDatabase(dsn string) {
	u, err := url.Parse(dsn)
	if err != nil {
		return
	}
	name := strings.TrimPrefix(u.Path, "/")
	if name == "" || name == "postgres" {
		return
	}
	admin := *u
	admin.Path = "/postgres"
	a, err := sql.Open("pgx", admin.String())
	if err != nil {
		return
	}
	defer a.Close()
	_, _ = a.Exec(`DROP DATABASE IF EXISTS "` + name + `" WITH (FORCE)`)
}

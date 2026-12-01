package guard

import (
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain gives the guard package its own database: the gate-in-the-hook tests
// run against PostgreSQL, and the run-suite script only pre-creates the older
// package suffixes. Open creates the suffixed database; the end of the run drops
// it so repeated gate runs leave the container clean.
func TestMain(m *testing.M) {
	db.SuffixTestDatabase("guard")
	code := m.Run()
	dropGuardDatabase(os.Getenv("ARTEX_PG_DSN"))
	os.Exit(code)
}

func dropGuardDatabase(dsn string) {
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

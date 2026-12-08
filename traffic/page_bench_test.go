package traffic

// Benchmarks for the console traffic list (GET /api/traffic) at realistic
// volume: 50k exchanges spread over 40 hosts, a fifth of them carrying rewrite
// trace rows. Seeding writes the same index tables Record() writes; the row
// shape matches what the recorder stores (see record.go), so query plans match.
//
// Run: go test ./traffic -run '^$' -bench 'BenchmarkPage|BenchmarkCount|BenchmarkHosts' -cpu 1 -benchmem -count 5

import (
	"database/sql"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

const benchTrafficRows = 50000

var (
	benchTrafficOnce sync.Once
	benchTrafficInst *Traffic
	benchTrafficErr  error
)

// benchTraffic builds one seeded index per test process and reuses it, so a
// -count=5 run measures the queries, not 5x the seeding.
func benchTraffic(b testing.TB) *Traffic {
	b.Helper()
	benchTrafficOnce.Do(func() {
		dir, err := os.MkdirTemp("", "artex-traffic-bench-")
		if err != nil {
			benchTrafficErr = err
			return
		}
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			benchTrafficErr = err
			return
		}
		benchTrafficErr = seedTrafficIndex(tr.db)
		benchTrafficInst = tr
	})
	if benchTrafficErr != nil {
		b.Fatalf("traffic fixture: %v", benchTrafficErr)
	}
	return benchTrafficInst
}

func seedTrafficIndex(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n); err != nil {
		return err
	}
	if n >= benchTrafficRows {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	base := time.Now().Add(-72 * time.Hour).Unix()
	methods := []string{"GET", "POST", "PUT", "DELETE"}
	statuses := []int{200, 200, 200, 204, 301, 400, 403, 404, 500}
	for i := 0; i < benchTrafficRows; i++ {
		host := fmt.Sprintf("app%d.example.com", i%40)
		path := fmt.Sprintf("/api/v1/resource/%d", i%5000)
		id := fmt.Sprintf("20261201-%06d-%08x", i, i*2654435761)
		if _, err := stmt.Exec(id, base+int64(i), host, methods[i%len(methods)],
			path, "https://"+host+path+"?q="+fmt.Sprint(i%97), statuses[i%len(statuses)],
			"application/json", 400+i%900, 1200+i%90000, ""); err != nil {
			return err
		}
	}
	// A fifth of the exchanges carry an applied rewrite row: the page's
	// per-row EXISTS probe over exchange_rewrites.
	if _, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,outcome,action,field)
SELECT id, 1, 'request', 'applied', 'set', 'header:X-Test' FROM exchanges WHERE (rowid % 5) = 0`); err != nil {
		return err
	}
	if err := stmt.Close(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Candidate indexes, measured when ARTEX_PERF_INDEX=1 to quantify the fix
	// idea in the report. Baseline runs create none.
	if os.Getenv("ARTEX_PERF_INDEX") == "1" {
		for _, ddl := range []string{
			`CREATE INDEX IF NOT EXISTS bench_ex_ts_id ON exchanges(ts DESC, id DESC)`,
			`CREATE INDEX IF NOT EXISTS bench_ex_host_ts ON exchanges(host, ts DESC)`,
		} {
			if _, err := db.Exec(ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

// TestTrafficPagePlans prints the SQLite plan for the count, the first page and
// the host picker. It is a diagnostic, not an assertion: run it with -v.
func TestTrafficPagePlans(t *testing.T) {
	tr := benchTraffic(t)
	where, args := tr.pageWhere(PageQuery{RespMin: -1, RespMax: -1})
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,` + rewrittenExistsSQL + ` FROM exchanges` +
		where + ` ORDER BY ts DESC, id DESC LIMIT 100 OFFSET 0`
	for _, q := range []struct {
		name string
		sql  string
		args []any
	}{
		{"count", `SELECT COUNT(*) FROM exchanges` + where, args},
		{"page", sel, args},
		{"hosts", `SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges GROUP BY host ORDER BY last DESC`, nil},
	} {
		rows, err := tr.db.Query(`EXPLAIN QUERY PLAN `+q.sql, q.args...)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: %s", q.name, detail)
		}
		rows.Close()
	}
	// Time the exact page SELECT with bound LIMIT/OFFSET vs literals.
	base := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,` + rewrittenExistsSQL + ` FROM exchanges` +
		where + ` ORDER BY ts DESC, id DESC `
	for _, c := range []struct {
		name string
		sql  string
		args []any
	}{
		{"bound 100/0", base + `LIMIT ? OFFSET ?`, append(append([]any{}, args...), 100, 0)},
		{"literal 100/0", base + `LIMIT 100 OFFSET 0`, args},
		{"bound 100/40000", base + `LIMIT ? OFFSET ?`, append(append([]any{}, args...), 100, 40000)},
	} {
		start := time.Now()
		rows, err := tr.db.Query(c.sql, c.args...)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for rows.Next() {
			var m ExchangeMeta
			if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.Rewritten); err != nil {
				t.Fatal(err)
			}
			n++
		}
		rows.Close()
		t.Logf("%s: %d rows in %s", c.name, n, time.Since(start))
	}
}

// BenchmarkPageDataOnly measures the page's SELECT without its COUNT.
func BenchmarkPageDataOnly(b *testing.B) {
	tr := benchTraffic(b)
	where, args := tr.pageWhere(PageQuery{RespMin: -1, RespMax: -1})
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,` + rewrittenExistsSQL + ` FROM exchanges` +
		where + ` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, err := tr.db.Query(sel, append(append([]any{}, args...), 100, 0)...)
		if err != nil {
			b.Fatal(err)
		}
		for rows.Next() {
			var m ExchangeMeta
			if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.Rewritten); err != nil {
				b.Fatal(err)
			}
		}
		rows.Close()
	}
}

func BenchmarkPageFirst(b *testing.B) {
	tr := benchTraffic(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 100); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPageDeep(b *testing.B) {
	tr := benchTraffic(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 400, 100); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPageFilteredHostStatus(b *testing.B) {
	tr := benchTraffic(b)
	q := PageQuery{Host: "app1", Status: "4xx", RespMin: -1, RespMax: -1}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := tr.Page(q, 0, 100); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCount(b *testing.B) {
	tr := benchTraffic(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tr.Count(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHosts(b *testing.B) {
	tr := benchTraffic(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tr.Hosts(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkGetTrafficHandlerCost is the two queries getTraffic runs per request:
// Page (which already counts) plus a second global Count.
func BenchmarkGetTrafficHandlerCost(b *testing.B) {
	tr := benchTraffic(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 100); err != nil {
			b.Fatal(err)
		}
		if _, err := tr.Count(); err != nil {
			b.Fatal(err)
		}
	}
}

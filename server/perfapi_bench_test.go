package server

// Benchmarks for the console read paths: the HTTP handlers behind the task
// list/detail, stats dashboard, findings, broadcast board, exploration graph,
// activity history and assets. They run against a seeded PostgreSQL like
// production; the seed is deterministic and created once per process.
//
// Run (with PG configured, see the perf recipe):
//
//	ARTEX_PG_DSN=postgres://artex:testpass@127.0.0.1:55432/artexperf_api?sslmode=disable \
//	go test ./server -run '^$' -bench 'BenchmarkAPI' -cpu 1 -benchmem -count 5
//
// The fixture is one exploration with 4k intents / 5k findings / 20k activity
// rows plus 150 other live tasks and 10k assets, matching a busy install.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type apiFixture struct {
	s    *Server
	h    http.Handler
	tok  string
	task string
	exp  int64
}

var (
	apiOnce sync.Once
	apiFix  *apiFixture
	apiErr  error
)

func apiFixtureFor(b *testing.B) *apiFixture {
	b.Helper()
	apiOnce.Do(func() { apiFix, apiErr = buildAPIFixture() })
	if apiErr != nil {
		b.Skipf("perf fixture unavailable (%v)", apiErr)
	}
	return apiFix
}

func buildAPIFixture() (*apiFixture, error) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		return nil, fmt.Errorf("ARTEX_PG_DSN unset")
	}
	dir, err := os.MkdirTemp("", "artex-api-perf-")
	if err != nil {
		return nil, err
	}
	m, err := NewManager(dir, "")
	if err != nil {
		return nil, err
	}
	s := New(context.Background(), m, dir, dir, dir)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		return nil, err
	}
	fx := &apiFixture{s: s, h: h, tok: tok}
	if err := fx.seed(m); err != nil {
		return nil, err
	}
	return fx, nil
}

func (fx *apiFixture) seed(m *Manager) error {
	pg := m.pg
	const fixtureDesc = "perf-api-fixture"
	var taskID int64
	var expID int64
	err := pg.QueryRow(`SELECT id, exploration_id FROM tasks WHERE description=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1`, fixtureDesc).Scan(&taskID, &expID)
	if err != nil {
		// Create through the HTTP API so the Manager owns the task (ResolveTask).
		rec := httptest.NewRecorder()
		body := fmt.Sprintf(`{"description":%q,"goal":"Probe https://staging.example.com/api/v1 for cross-tenant object access and record one confirmed finding as evidence"}`, fixtureDesc)
		req := httptest.NewRequest("POST", "/api/tasks", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+fx.tok)
		fx.h.ServeHTTP(rec, req)
		if rec.Code != 201 {
			return fmt.Errorf("create fixture task: %d %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			return err
		}
		fx.task, _ = out["id"].(string)
		expID = int64(out["exploration_id"].(float64))
		if err := pg.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, expID).Scan(&taskID); err != nil {
			return err
		}
	} else {
		fx.task = fmt.Sprintf("%d", taskID)
	}
	fx.exp = expID
	return seedPerfVolume(pg, taskID, expID)
}

// seedPerfVolume bulk-loads volume that mirrors a long-running task. It writes
// the same tables the production insert paths write; 4k nodes / 20k activity
// rows through AddNode/Activity one at a time would take minutes, and the shape
// the queries see (payload size, state mix, index coverage) is what matters.
func seedPerfVolume(pg *db.DB, taskID, expID int64) error {
	var have int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, expID).Scan(&have); err != nil {
		return err
	}
	if have >= 4000 {
		return nil
	}
	// 10k assets: 8k root domains + 2k HTTP services, spread over 40 companies.
	if _, err := pg.Exec(`
INSERT INTO assets(type, domain, root_domain, last_seen)
SELECT 'root_domain', 'perf'||g||'.example.com', 'perf'||g||'.example.com', now() - (g||' minutes')::interval
FROM generate_series(1,8000) g
ON CONFLICT DO NOTHING`); err != nil {
		return err
	}
	if _, err := pg.Exec(`
INSERT INTO assets(type, domain, url, root_domain, service_type, status_code, last_seen)
SELECT 'service', 'svc'||g||'.perf.example.com', 'https://svc'||g||'.perf.example.com/api', 'svc'||g||'.perf.example.com', 'http', 200, now() - (g||' minutes')::interval
FROM generate_series(1,2000) g
ON CONFLICT DO NOTHING`); err != nil {
		return err
	}

	// Nodes: goals, intents (the stats handler reads every intent row), facts,
	// finding nodes and digests.
	if _, err := pg.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin, owner, created_at)
SELECT $1, 'intent',
       jsonb_build_object(
         'summary', 'Probe endpoint /api/v1/resource/'||g||' for broken object-level authorization on the staging tenant',
         'description', 'Enumerate the object ids reachable from the authenticated session, then request them as a second user. Compare responses for cross-tenant data and record the exact request pair as evidence.',
         'expected', 'A 200 response carrying tenant B data proves IDOR.',
         'asset_ids', jsonb_build_array((g % 8000) + 1)),
       g % 5,
       CASE WHEN g % 17 = 0 THEN 'running' WHEN g % 3 = 0 THEN 'open' WHEN g % 11 = 0 THEN 'blocked' ELSE 'done' END,
       'planner', 'planner', now() - (g||' seconds')::interval
FROM generate_series(1,4000) g`, expID); err != nil {
		return err
	}
	if _, err := pg.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, state, created_at)
SELECT $1, 'goal', jsonb_build_object('summary','Goal #'||g||': prove or disprove the access-control hypothesis'),
       CASE WHEN g % 2 = 0 THEN 'met' ELSE 'open' END, now() - (g||' seconds')::interval
FROM generate_series(1,200) g`, expID); err != nil {
		return err
	}
	if _, err := pg.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, state, created_at)
SELECT $1, 'fact', jsonb_build_object('summary','Fact #'||g||': /api/v1/resource/'||g||' returns 200 for the second tenant','confidence','verified'),
       'confirmed', now() - (g||' seconds')::interval
FROM generate_series(1,1000) g`, expID); err != nil {
		return err
	}

	// Findings: 5k on the fixture task + 1k spread over other tasks. 500 of them
	// also get a graph node (as the worker path creates them), so the task-scoped
	// findings view exercises the node↔metadata join. The list query also counts
	// finding_traffic_bindings per row, so seed bindings for a fifth of them.
	if _, err := pg.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, state, created_at)
SELECT $1, 'finding', jsonb_build_object('summary','Finding #'||g||' in /api/v1/resource/'||g,'severity','high'),
       'confirmed', now() - (g||' seconds')::interval
FROM generate_series(1,500) g`, expID); err != nil {
		return err
	}
	if _, err := pg.Exec(`
INSERT INTO findings(task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, status, report_state, created_at)
SELECT $1,
       (SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding' ORDER BY id LIMIT 1 OFFSET (g - 1)),
       (ARRAY['idor','xss','sqli','ssrf','auth-bypass','info-disclosure'])[1 + g % 6],
       'Finding #'||g||' in /api/v1/resource/'||g,
       (ARRAY['critical','high','medium','low'])[1 + g % 4],
       'Cross-tenant object access on the staging API confirmed by replaying the request with a second account. Row '||g||'.',
       'PUT /api/v1/resource/'||g||' HTTP/1.1'||chr(10)||'Host: staging.example.com'||chr(10)||chr(10)||'{"tenant":"B"}',
       'work'||(1 + g % 8),
       jsonb_build_array((g % 8000) + 1, (g % 8000) + 2),
       (ARRAY['pending','confirmed','resolved','false_positive'])[1 + g % 4],
       (ARRAY['none','submitted','accepted'])[1 + g % 3],
       now() - (g||' seconds')::interval
FROM generate_series(1,5000) g`, taskID); err != nil {
		return err
	}
	if _, err := pg.Exec(`
INSERT INTO findings(task_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, created_at)
SELECT src.id, 'info-disclosure', 'Seed finding '||g||' for task '||src.id, 'low', 'seed summary', 'seed evidence', 'work1', '[]'::jsonb, now() - (g||' minutes')::interval
FROM (SELECT id, row_number() OVER () AS rn FROM tasks ORDER BY id LIMIT 150) src, generate_series(1,7) g
WHERE src.rn <= 150`); err != nil {
		return err
	}
	if _, err := pg.Exec(`
INSERT INTO traffic_evidence_snapshots(id, source_traffic_id, captured_at, url, method, status, req_head, resp_head, req_hash, resp_hash, req_len, resp_len)
SELECT 'perf-snap-'||g, 'perf-ex-'||g, 1700000000+g, 'https://staging.example.com/api/v1/resource/'||g, 'GET', 200,
       'GET / HTTP/1.1', 'HTTP/1.1 200 OK', 'h'||g, 'h'||(g+1), 100, 200
FROM generate_series(1,1000) g
ON CONFLICT DO NOTHING`); err != nil {
		return err
	}
	if _, err := pg.Exec(`
INSERT INTO finding_traffic_bindings(finding_id, snapshot_id, position)
SELECT f.id, 'perf-snap-'||(1 + (f.id % 1000)), 0
FROM findings f WHERE f.task_id=$1 ORDER BY f.id LIMIT 1000
ON CONFLICT DO NOTHING`, taskID); err != nil {
		return err
	}

	// Activity: 20k rows for the fixture exploration, plus 200 per other task so
	// the task-list metrics query has real per-task work to aggregate.
	if _, err := pg.Exec(`
INSERT INTO activity(exploration_id, worker, kind, tool, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
SELECT $1, 'work'||(1 + g % 8),
       (ARRAY['tool_use','tool_result','thinking','result'])[1 + g % 4],
       (ARRAY['Bash','WebFetch','record_fact','submit_finding'])[1 + g % 4],
       'Step '||g||': probed /api/v1/resource/'||g||' and compared the two tenants',
       '{"command":"curl -s -H \"Authorization: Bearer $TOKEN_B\" https://staging.example.com/api/v1/resource/'||g||'"}',
       jsonb_build_object('tool_use_id','toolu_'||g,'duration_ms', 120 + g % 900),
       (CASE WHEN g % 4 = 3 THEN 1200 + g ELSE NULL END),
       (CASE WHEN g % 4 = 3 THEN 300 + g ELSE NULL END),
       (CASE WHEN g % 4 = 3 THEN 4000 ELSE NULL END),
       (CASE WHEN g % 4 = 3 THEN 80 ELSE NULL END),
       now() - (g||' seconds')::interval
FROM generate_series(1,20000) g`, expID); err != nil {
		return err
	}
	if _, err := pg.Exec(`
INSERT INTO activity(exploration_id, worker, kind, summary, metadata, input_tokens, output_tokens, created_at)
SELECT t.exploration_id, 'work1', (ARRAY['tool_use','tool_result','thinking','result'])[1 + g % 4],
       'other task step '||g, '{}'::jsonb,
       (CASE WHEN g % 4 = 3 THEN 500 ELSE NULL END), (CASE WHEN g % 4 = 3 THEN 200 ELSE NULL END),
       now() - (g||' seconds')::interval
FROM (SELECT id, exploration_id FROM tasks WHERE deleted_at IS NULL AND id <> $1 ORDER BY id LIMIT 150) t,
     generate_series(1,40) g`, taskID); err != nil {
		return err
	}
	// Edges: a chain plus fan-out so the graph endpoint and its JSON encoding
	// carry realistic volume.
	if _, err := pg.Exec(`
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
SELECT $1, a.id, 'yields', b.id
FROM (SELECT id, row_number() OVER (ORDER BY id) rn FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' ORDER BY id LIMIT 2000) a
JOIN (SELECT id, row_number() OVER (ORDER BY id) rn FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' ORDER BY id LIMIT 1000) b
  ON b.rn = 1 + (a.rn % 1000)
WHERE a.rn % 2 = 0
ON CONFLICT DO NOTHING`, expID); err != nil {
		return err
	}
	return nil
}

// doAPI issues one authenticated request against the shared handler.
func (fx *apiFixture) doAPI(method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+fx.tok)
	rec := httptest.NewRecorder()
	fx.h.ServeHTTP(rec, req)
	return rec
}

func benchRoute(b *testing.B, path string) {
	fx := apiFixtureFor(b)
	// Warm the route once so one-time setup (lazy task load) is not in b.N.
	if rec := fx.doAPI("GET", path); rec.Code != 200 {
		b.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := fx.doAPI("GET", path)
		if rec.Code != 200 {
			b.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
		_, _ = io.Copy(io.Discard, rec.Body)
	}
}

func BenchmarkAPIStats(b *testing.B) {
	fx := apiFixtureFor(b)
	benchRoute(b, "/api/stats?task="+fx.task)
}

func BenchmarkAPITasksList(b *testing.B) {
	benchRoute(b, "/api/tasks")
}

func BenchmarkAPITaskDetail(b *testing.B) {
	fx := apiFixtureFor(b)
	benchRoute(b, "/api/tasks/"+fx.task)
}

func BenchmarkAPIFindingsTask(b *testing.B) {
	fx := apiFixtureFor(b)
	benchRoute(b, "/api/exploration/findings?task="+fx.task)
}

func BenchmarkAPIFindingsGlobalPage1(b *testing.B) {
	benchRoute(b, "/api/exploration/findings?page=1&limit=20")
}

func BenchmarkAPIFindingsGlobalDeepPage(b *testing.B) {
	benchRoute(b, "/api/exploration/findings?page=250&limit=20")
}

func BenchmarkAPIFindingsGlobalSeveritySort(b *testing.B) {
	benchRoute(b, "/api/exploration/findings?page=1&limit=20&sort=severity")
}

func BenchmarkAPIFindingsStats(b *testing.B) {
	benchRoute(b, "/api/exploration/findings/stats")
}

func BenchmarkAPIBroadcastPage1(b *testing.B) {
	fx := apiFixtureFor(b)
	benchRoute(b, "/api/exploration/nodes?task="+fx.task+"&page=1&size=20")
}

func BenchmarkAPIBroadcastDeepPage(b *testing.B) {
	fx := apiFixtureFor(b)
	benchRoute(b, "/api/exploration/nodes?task="+fx.task+"&page=200&size=20")
}

func BenchmarkAPIGraph(b *testing.B) {
	fx := apiFixtureFor(b)
	benchRoute(b, "/api/exploration/graph?task="+fx.task)
}

func BenchmarkAPIIntents(b *testing.B) {
	fx := apiFixtureFor(b)
	benchRoute(b, "/api/exploration/intents?task="+fx.task+"&limit=300")
}

func BenchmarkAPIActivityHistory(b *testing.B) {
	fx := apiFixtureFor(b)
	benchRoute(b, "/api/exploration/activity/history?task="+fx.task+"&session=main&limit=200")
}

func BenchmarkAPIAssetsFirstPage(b *testing.B) {
	benchRoute(b, "/api/assets?type=root_domain&limit=50")
}

func BenchmarkAPIAssetsDeepPage(b *testing.B) {
	benchRoute(b, "/api/assets?type=root_domain&limit=50&offset=4000")
}

func BenchmarkAPIAssetsCounts(b *testing.B) {
	benchRoute(b, "/api/assets/counts")
}

// BenchmarkTokenDailyAll is the store call behind GET /api/tokens/daily (the
// dashboard's 15 s slow poll).
func BenchmarkTokenDailyAll(b *testing.B) {
	fx := apiFixtureFor(b)
	pg := fx.s.m.pg
	if _, err := pg.TokenDailyAll(30); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := pg.TokenDailyAll(30); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkTokenDailyAllWindow is BenchmarkTokenDailyAll with long-lived
// history: result rows older than the 30-day window make the difference between
// an all-result scan and a created_at range scan visible, matching an install
// that has been running for a while.
func BenchmarkTokenDailyAllWindow(b *testing.B) {
	fx := apiFixtureFor(b)
	pg := fx.s.m.pg
	task, err := pg.CreateTask("perf-token-window", "scale", nil, 0, 0)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_ = pg.DeleteTask(task.ID)
	})
	if _, err := pg.Exec(`INSERT INTO activity(exploration_id, kind, input_tokens, output_tokens, created_at)
SELECT $1, 'result', 1, 1, now() - interval '40 days' - (g||' seconds')::interval
FROM generate_series(1,200000) g`, task.ExplorationID); err != nil {
		b.Fatal(err)
	}
	if _, err := pg.Exec(`ANALYZE activity`); err != nil {
		b.Fatal(err)
	}
	if _, err := pg.TokenDailyAll(30); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := pg.TokenDailyAll(30); err != nil {
			b.Fatal(err)
		}
	}
}

// TestPerfAPIExperiments measures candidate fixes on the live fixture and then
// undoes them, so the report's "expected speedup" is measured, not guessed.
// Run with ARTEX_PERF_INDEX=1 and -v.
func TestPerfAPIExperiments(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" || os.Getenv("ARTEX_PERF_INDEX") != "1" {
		t.Skip("set ARTEX_PG_DSN and ARTEX_PERF_INDEX=1")
	}
	fix, err := buildAPIFixture()
	if err != nil {
		t.Skipf("fixture: %v", err)
	}
	pg := fix.s.m.pg
	as := pg.Assets()
	measure := func(name string, f func() error) time.Duration {
		var ds []time.Duration
		for i := 0; i < 10; i++ {
			start := time.Now()
			if err := f(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			ds = append(ds, time.Since(start))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		t.Logf("%-40s p50=%8s", name, ds[len(ds)/2])
		return ds[len(ds)/2]
	}
	before := measure("assets.QueryByType before", func() error { _, err := as.QueryByType("root_domain", 50, 0); return err })
	if _, err := pg.Exec(`CREATE INDEX IF NOT EXISTS perf_assets_type_seen_id ON assets(type, last_seen DESC, id DESC)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`ANALYZE assets`); err != nil {
		t.Fatal(err)
	}
	after := measure("assets.QueryByType after idx+analyze", func() error { _, err := as.QueryByType("root_domain", 50, 0); return err })
	t.Logf("assets speedup: %.1fx", float64(before)/float64(after))
	if _, err := pg.Exec(`DROP INDEX IF EXISTS perf_assets_type_seen_id`); err != nil {
		t.Fatal(err)
	}

	// Activity latest-activity: the LATERAL re-scans the whole per-task activity
	// index and sorts it. MAX(created_at) / ORDER BY id DESC LIMIT 1 is O(1) at
	// the index tail.
	var taskID int64
	if err := pg.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, fix.exp).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	measure("latest-activity ORDER BY created_at (current)", func() error {
		var ts float64
		return pg.QueryRow(`SELECT EXTRACT(EPOCH FROM created_at)::bigint FROM activity WHERE exploration_id=$1 ORDER BY created_at DESC LIMIT 1`, fix.exp).Scan(&ts)
	})
	measure("latest-activity MAX(created_at)", func() error {
		var ts float64
		return pg.QueryRow(`SELECT EXTRACT(EPOCH FROM MAX(created_at))::bigint FROM activity WHERE exploration_id=$1`, fix.exp).Scan(&ts)
	})
	measure("latest-activity ORDER BY id DESC", func() error {
		var ts float64
		return pg.QueryRow(`SELECT EXTRACT(EPOCH FROM created_at)::bigint FROM activity WHERE exploration_id=$1 ORDER BY id DESC LIMIT 1`, fix.exp).Scan(&ts)
	})

	// Where does the assets page time actually go? Compare the full wide SELECT
	// with a narrow one and with a scan of the same rows in Go.
	measure("assets raw narrow SELECT", func() error {
		rows, err := pg.Query(`SELECT id,type,domain FROM assets WHERE type=$1 ORDER BY last_seen DESC, id DESC LIMIT 50`, "root_domain")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var typ, domain string
			if err := rows.Scan(&id, &typ, &domain); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	measure("assets raw wide SELECT (all cols)", func() error {
		rows, err := pg.Query(`SELECT id, type, company_id, array_to_json(task_ids)::text,
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(c_segment::text,''), port,
       COALESCE(icp,''), array_to_json(bound_domains)::text, array_to_json(open_ports)::text, COALESCE(record_type,''),
       array_to_json(record_value)::text, COALESCE(bundle_id,''), COALESCE(app_name,''),
       COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
       COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''),
       COALESCE(favicon_mmh3,''), status_code, content_length,
       COALESCE(page_title,''), array_to_json(technologies)::text, array_to_json(auth)::text,
       COALESCE(method,''), array_to_json(params)::text, extra, last_seen::text
FROM assets WHERE type=$1 ORDER BY last_seen DESC, id DESC LIMIT 50`, "root_domain")
		if err != nil {
			return err
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			n++
		}
		return rows.Err()
	})
	// The wide SELECT names its last expression `last_seen` (::text), so
	// ORDER BY last_seen binds to that text output and cannot use the index.
	// Qualifying the table column restores the index scan.
	measure("assets wide ORDER BY assets.last_seen", func() error {
		rows, err := pg.Query(`SELECT id, type, COALESCE(domain,''), last_seen::text FROM assets WHERE type=$1 ORDER BY assets.last_seen DESC, assets.id DESC LIMIT 50`, "root_domain")
		if err != nil {
			return err
		}
		return rows.Close()
	})
	// A count+page with a keyset cursor for comparison.
	measure("assets keyset page", func() error {
		rows, err := pg.Query(`SELECT id FROM assets WHERE type=$1 AND (last_seen, id) < ($2::timestamptz, $3::bigint) ORDER BY last_seen DESC, id DESC LIMIT 50`,
			"root_domain", time.Now().Add(time.Hour), 1<<40)
		if err != nil {
			return err
		}
		return rows.Close()
	})

	// Full task-list metrics query vs a variant whose latest-activity lateral
	// orders by id (monotonic) instead of created_at, and whose running-intent
	// count leans on a partial index.
	metricsSQL := func(latestOrder string) string {
		return `SELECT task.exploration_id,
       COALESCE(token_metrics.input_tokens,0),
       COALESCE(latest_activity.created_at,0),
       COALESCE(goal_metrics.total,0), COALESCE(intent_metrics.running,0)
FROM tasks task
LEFT JOIN LATERAL (SELECT SUM(input_tokens) AS input_tokens FROM activity
       WHERE exploration_id=task.exploration_id AND kind='result') token_metrics ON true
LEFT JOIN LATERAL (SELECT EXTRACT(EPOCH FROM created_at)::bigint AS created_at FROM activity
       WHERE exploration_id=task.exploration_id ORDER BY ` + latestOrder + ` LIMIT 1) latest_activity ON true
LEFT JOIN LATERAL (SELECT COUNT(*) AS total FROM exploration_nodes
       WHERE exploration_id=task.exploration_id AND kind='goal') goal_metrics ON true
LEFT JOIN LATERAL (SELECT COUNT(*) AS running FROM exploration_nodes
       WHERE exploration_id=task.exploration_id AND kind='intent' AND state='running') intent_metrics ON true
WHERE task.deleted_at IS NULL`
	}
	measure("metrics latest ORDER BY created_at", func() error {
		rows, err := pg.Query(metricsSQL("created_at DESC"))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a, b, c, d, e int64
			if err := rows.Scan(&a, &b, &c, &d, &e); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	measure("metrics latest ORDER BY id DESC", func() error {
		rows, err := pg.Query(metricsSQL("id DESC"))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a, b, c, d, e int64
			if err := rows.Scan(&a, &b, &c, &d, &e); err != nil {
				return err
			}
		}
		return rows.Err()
	})

	// Findings severity sort: CASE expression over the whole table. A partial
	measure("findings sev-sort before", func() error {
		rows, err := pg.Query(`SELECT id FROM findings ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, created_at DESC, id DESC LIMIT 20`)
		if err != nil {
			return err
		}
		return rows.Close()
	})
	if _, err := pg.Exec(`CREATE INDEX IF NOT EXISTS perf_findings_sev ON findings ((CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, created_at DESC, id DESC)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`ANALYZE findings`); err != nil {
		t.Fatal(err)
	}
	measure("findings sev-sort after expr index", func() error {
		rows, err := pg.Query(`SELECT id FROM findings ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, created_at DESC, id DESC LIMIT 20`)
		if err != nil {
			return err
		}
		return rows.Close()
	})
	if _, err := pg.Exec(`DROP INDEX IF EXISTS perf_findings_sev`); err != nil {
		t.Fatal(err)
	}
}

// TestPerfAPIComponents times each store call behind the handlers so a handler's
// cost can be split across its queries. Run with -v; times are medians of 20.
func TestPerfAPIComponents(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("ARTEX_PG_DSN unset")
	}
	fix, err := buildAPIFixture()
	if err != nil {
		t.Skipf("fixture: %v", err)
	}
	pg := fix.s.m.pg
	as := pg.Assets()
	es := pg.Exploration(fix.exp)
	var taskID int64
	if err := pg.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, fix.exp).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	median := func(name string, f func() error) {
		var ds []time.Duration
		for i := 0; i < 20; i++ {
			start := time.Now()
			if err := f(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			ds = append(ds, time.Since(start))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		t.Logf("%-34s p50=%8s  min=%8s  max=%8s", name, ds[len(ds)/2], ds[0], ds[len(ds)-1])
	}
	median("assets.CountByType(root)", func() error { _, err := as.CountByType("root_domain"); return err })
	median("assets.QueryByType(root,50,0)", func() error { _, err := as.QueryByType("root_domain", 50, 0); return err })
	median("assets.QueryByType(root,50,4000)", func() error { _, err := as.QueryByType("root_domain", 50, 4000); return err })
	median("assets.CountsByType", func() error { _, err := as.CountsByType(); return err })
	median("nodes.ListByKind(intent,100000)", func() error { _, err := es.ListByKind("intent", 100000); return err })
	median("nodes.ListByKind(goal,10000)", func() error { _, err := es.ListByKind("goal", 10000); return err })
	median("nodes.Stats", func() error { _, err := es.Stats(); return err })
	median("nodes.ListByKind(finding,200)", func() error { _, err := es.ListByKind("finding", 200); return err })
	median("nodes.NodesPage(1,20)", func() error { _, _, err := es.NodesPage(db.NodeFilter{}, 1, 20); return err })
	median("nodes.NodesPage(200,20)", func() error { _, _, err := es.NodesPage(db.NodeFilter{}, 200, 20); return err })
	median("nodes.Nodes(2000)+Edges(5000)", func() error {
		if _, err := es.Nodes(2000); err != nil {
			return err
		}
		_, err := es.Edges(5000)
		return err
	})
	median("findings.FindingMetaByNodeID", func() error { _, err := pg.FindingMetaByNodeID(taskID); return err })
	median("findings.ListFindingsPage(1,20)", func() error { _, _, err := pg.ListFindingsPage(db.FindingFilter{}, 1, 20); return err })
	median("findings.ListFindingsPage(250,20)", func() error { _, _, err := pg.ListFindingsPage(db.FindingFilter{}, 250, 20); return err })
	median("findings.ListFindingsPage(sort=sev)", func() error {
		_, _, err := pg.ListFindingsPage(db.FindingFilter{Sort: "severity"}, 1, 20)
		return err
	})
	median("findings.FindingStatsForCompany", func() error { _, err := pg.FindingStatsForCompany(""); return err })
	median("tasks.TaskListMetricsAll", func() error { _, err := pg.TaskListMetricsAll(); return err })
	median("activity.ActivityPage(main)", func() error {
		_, _, err := es.ActivityPage(db.ActivitySessionFilter{Main: true}, 0, 200)
		return err
	})
	median("tokens.TokenDailyAll(30)", func() error { _, err := pg.TokenDailyAll(30); return err })

	// Scale test: findings grow without bound across tasks. Add 45k rows on a
	// scratch task, measure the global list/stats at 50k total, then delete them.
	var scratchTask int64
	scratch, err := pg.CreateTask("perf-api-scale-scratch", "scratch", nil, 0, 0)
	if err != nil {
		t.Logf("scale test skipped (create task): %v", err)
		return
	}
	scratchTask = scratch.ID
	defer func() {
		// DeleteTask is a soft delete; remove the rows explicitly so the fixture
		// returns to its documented size.
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, scratchTask)
		_ = pg.DeleteTask(scratchTask)
	}()
	if _, err := pg.Exec(`
INSERT INTO findings(task_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, status, report_state, created_at)
SELECT $1, (ARRAY['idor','xss','sqli','ssrf'])[1+g%4], 'Scale finding '||g, (ARRAY['critical','high','medium','low'])[1+g%4],
       'scale summary '||g, 'scale evidence', 'work1', jsonb_build_array((g % 8000)+1), 'pending', 'none', now() - (g||' seconds')::interval
FROM generate_series(1,45000) g`, scratchTask); err != nil {
		t.Logf("scale test skipped (insert findings): %v", err)
		return
	}
	median("findings@50k.ListFindingsPage(1,20)", func() error { _, _, err := pg.ListFindingsPage(db.FindingFilter{}, 1, 20); return err })
	median("findings@50k.ListFindingsPage(2500,20)", func() error { _, _, err := pg.ListFindingsPage(db.FindingFilter{}, 2500, 20); return err })
	median("findings@50k.ListFindingsPage(sort=sev)", func() error {
		_, _, err := pg.ListFindingsPage(db.FindingFilter{Sort: "severity"}, 1, 20)
		return err
	})
	median("findings@50k.FindingStatsForCompany", func() error { _, err := pg.FindingStatsForCompany(""); return err })
	median("activity@TokenDailyAll(30)", func() error { _, err := pg.TokenDailyAll(30); return err })
}

// TestPerfAPIExplain logs EXPLAIN (ANALYZE, BUFFERS) for the SQL behind the
// handlers. The statements are the ones the db layer builds (copied here so the
// plan can be read without tracing a request); keep them in sync with
// db/findings.go, db/exploration_nodes.go and db/exploration_metrics.go.
func TestPerfAPIExplain(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("ARTEX_PG_DSN unset")
	}
	fix, err := buildAPIFixture()
	if err != nil {
		t.Skipf("fixture: %v", err)
	}
	pg := fix.s.m.pg
	var taskID int64
	if err := pg.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, fix.exp).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	stmts := []struct {
		name string
		sql  string
		args []any
	}{
		{
			"findings_page_count",
			`SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id`,
			nil,
		},
		{
			"findings_page_select",
			`SELECT f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
       f.evidence, f.worker, f.asset_ids, COALESCE(f.status, 'pending'), COALESCE(f.report_state, 'none'), f.created_at,
       COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
       f.poe_level, COALESCE(f.verification_status, 'unverified'), COALESCE(f.verification_note, ''),
       f.counterevidence, f.confidence_rationale,
  (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id), f.duplicate_of
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		ORDER BY f.created_at DESC, f.id DESC
		LIMIT 20 OFFSET 0`,
			nil,
		},
		{
			"findings_severity_sort",
			`SELECT f.id, f.created_at FROM findings f ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC LIMIT 20`,
			nil,
		},
		{
			"findings_task_meta",
			`SELECT node_id, id, COALESCE(status,'pending'), asset_ids, (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id), duplicate_of, poe_level FROM findings WHERE task_id=$1 AND node_id IS NOT NULL`,
			[]any{taskID},
		},
		{
			"nodes_page_count",
			`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1`,
			[]any{fix.exp},
		},
		{
			"nodes_page_select_deep",
			`SELECT id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), COALESCE(blocked_reason,''), COALESCE(delete_reason,''), COALESCE(pause_reason,''), created_at FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id DESC LIMIT 20 OFFSET 3980`,
			[]any{fix.exp},
		},
		{
			"stats_intents_list",
			`SELECT id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), COALESCE(blocked_reason,''), COALESCE(delete_reason,''), COALESCE(pause_reason,''), created_at FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' ORDER BY id DESC LIMIT 100000`,
			[]any{fix.exp},
		},
		{
			"stats_intents_count",
			`SELECT COUNT(*) FILTER (WHERE state='running'), COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`,
			[]any{fix.exp},
		},
		{
			"task_list_metrics",
			`SELECT task.exploration_id,
       COALESCE(token_metrics.input_tokens,0), COALESCE(token_metrics.output_tokens,0),
       COALESCE(token_metrics.cache_read_tokens,0), COALESCE(token_metrics.cache_write_tokens,0),
       COALESCE(latest_activity.created_at,0),
       COALESCE(goal_metrics.total,0), COALESCE(goal_metrics.met,0), COALESCE(intent_metrics.running,0),
       COALESCE(finding_metrics.critical,0), COALESCE(finding_metrics.high,0),
       COALESCE(finding_metrics.medium,0), COALESCE(finding_metrics.low,0)
FROM tasks task
LEFT JOIN LATERAL (SELECT SUM(input_tokens) AS input_tokens, SUM(output_tokens) AS output_tokens,
       SUM(cache_read_tokens) AS cache_read_tokens, SUM(cache_write_tokens) AS cache_write_tokens
       FROM activity WHERE exploration_id=task.exploration_id AND kind='result') token_metrics ON true
LEFT JOIN LATERAL (SELECT EXTRACT(EPOCH FROM created_at)::bigint AS created_at FROM activity
       WHERE exploration_id=task.exploration_id ORDER BY created_at DESC LIMIT 1) latest_activity ON true
LEFT JOIN LATERAL (SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE state='met') AS met
       FROM exploration_nodes WHERE exploration_id=task.exploration_id AND kind='goal') goal_metrics ON true
LEFT JOIN LATERAL (SELECT COUNT(*) AS running FROM exploration_nodes
       WHERE exploration_id=task.exploration_id AND kind='intent' AND state='running') intent_metrics ON true
LEFT JOIN LATERAL (SELECT COUNT(*) FILTER (WHERE severity='critical') AS critical,
       COUNT(*) FILTER (WHERE severity='high') AS high, COUNT(*) FILTER (WHERE severity='medium') AS medium,
       COUNT(*) FILTER (WHERE severity='low') AS low FROM findings WHERE task_id=task.id) finding_metrics ON true
WHERE task.deleted_at IS NULL`,
			nil,
		},
		{
			"assets_type_page",
			`SELECT id, type, company_id, array_to_json(task_ids)::text FROM assets WHERE type=$1 ORDER BY last_seen DESC, id DESC LIMIT 50 OFFSET 4000`,
			[]any{"root_domain"},
		},
		{
			"assets_wide_page0",
			`SELECT id, type, company_id, array_to_json(task_ids)::text,
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(c_segment::text,''), port,
       COALESCE(icp,''), array_to_json(bound_domains)::text, array_to_json(open_ports)::text, COALESCE(record_type,''),
       array_to_json(record_value)::text, COALESCE(bundle_id,''), COALESCE(app_name,''),
       COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
       COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''),
       COALESCE(favicon_mmh3,''), status_code, content_length,
       COALESCE(page_title,''), array_to_json(technologies)::text, array_to_json(auth)::text,
       COALESCE(method,''), array_to_json(params)::text, extra, last_seen::text
FROM assets WHERE type=$1 ORDER BY last_seen DESC, id DESC LIMIT 50 OFFSET 0`,
			[]any{"root_domain"},
		},
	}
	for _, st := range stmts {
		func() {
			rows, err := pg.Query(`EXPLAIN (ANALYZE, BUFFERS) `+st.sql, st.args...)
			if err != nil {
				t.Errorf("%s: %v", st.name, err)
				return
			}
			defer rows.Close()
			t.Logf("--- %s", st.name)
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Errorf("%s: %v", st.name, err)
					return
				}
				t.Logf("    %s", line)
			}
		}()
	}
}

// replayWriter cancels the request after n writes so a streaming handler that
// would otherwise stay open returns once its replay is done.
type replayWriter struct {
	n      int
	writes int
	cancel context.CancelFunc
}

func (w *replayWriter) Header() http.Header { return http.Header{} }
func (w *replayWriter) WriteHeader(int)     {}
func (w *replayWriter) Flush()              {}
func (w *replayWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes >= w.n {
		w.cancel()
	}
	return len(p), nil
}

// BenchmarkSSELogReplay is the log stream's 1000-line catch-up. The baseline
// verified the JWT once per line; the fix verifies at connect and on pings.
func BenchmarkSSELogReplay(b *testing.B) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key}
	s.pwdState.Store(pwdReady)
	tok, err := signJWTVersion(key, 0)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		logSink.add(LogLine{Level: "info", Tag: "bench", Text: "replay line"})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/logs/stream?since=0", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		ctx, cancel := context.WithCancel(req.Context())
		w := &replayWriter{n: 1000, cancel: cancel}
		s.streamLogs(w, req.WithContext(ctx))
		cancel()
	}
}

// BenchmarkSessionOK measures the per-event token re-check the SSE handlers do
// for every replayed row (streamActivity / streamLogs).
func BenchmarkSessionOK(b *testing.B) {
	fx := apiFixtureFor(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !fx.s.sessionOK(fx.tok) {
			b.Fatal("token rejected")
		}
	}
}

package db

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// TestSchemaIsIdempotentOverMainShapedCompanyScope applies schema.sql to a
// database that still has main's company_scope shape (no approved_by_operator
// column) and rows in it, then applies it twice more. The column is added
// without losing a row, pre-existing rules are backfilled as operator-approved
// once, and an agent-written rule inserted after the upgrade stays unapproved
// across later starts. schema.sql runs on every boot, so the second part is the
// property that matters: a restart must not approve what the agent wrote.
func TestSchemaIsIdempotentOverMainShapedCompanyScope(t *testing.T) {
	dsn, name := scratchDSN(t, "schema_idempotent")
	defer dropScratchDB(t, name)
	if err := ensureDatabase(dsn); err != nil {
		t.Fatalf("create scratch database: %v", err)
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Ping(); err != nil {
		t.Fatalf("ping scratch database: %v", err)
	}

	// Main's shape: companies plus company_scope without the approval flag.
	for _, stmt := range []string{
		`CREATE TABLE companies (
			id BIGSERIAL PRIMARY KEY,
			name TEXT NOT NULL,
			nkey TEXT NOT NULL UNIQUE,
			logo TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`CREATE TABLE company_scope (
			id BIGSERIAL PRIMARY KEY,
			company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			domain TEXT,
			net CIDR,
			value TEXT,
			raw TEXT NOT NULL,
			reason TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`INSERT INTO companies(name, nkey) VALUES ('Legacy Co', 'legacy co')`,
		`INSERT INTO company_scope(company_id, kind, domain, raw, reason)
		 SELECT id, 'domain', 'legacy.test', 'legacy.test', 'operator' FROM companies`,
		`INSERT INTO company_scope(company_id, kind, net, raw, reason)
		 SELECT id, 'cidr', '198.51.100.0/24', '198.51.100.0/24', 'operator' FROM companies`,
		`INSERT INTO company_scope(company_id, kind, value, raw, reason)
		 SELECT id, 'icp', 'legacy filing 1', 'legacy filing 1', 'operator' FROM companies`,
	} {
		if _, err := conn.Exec(stmt); err != nil {
			t.Fatalf("seed main-shaped schema (%s): %v", stmt, err)
		}
	}

	ctx := context.Background()
	for pass := 1; pass <= 3; pass++ {
		if pass == 3 {
			// An agent-written rule arrives after the upgrade, before this boot.
			if _, err := conn.Exec(`INSERT INTO company_scope(company_id, kind, domain, raw, reason, approved_by_operator)
				SELECT id, 'domain', 'agent-upgrade.test', 'agent-upgrade.test', 'agent', FALSE FROM companies`); err != nil {
				t.Fatalf("insert agent rule: %v", err)
			}
		}
		if err := applySchemaWithRetry(ctx, conn, time.Sleep); err != nil {
			t.Fatalf("schema pass %d: %v", pass, err)
		}
	}

	var rows int
	if err := conn.QueryRow(`SELECT count(*) FROM company_scope`).Scan(&rows); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if rows != 4 {
		t.Fatalf("company_scope has %d rows after three schema passes, want 4", rows)
	}
	for _, tc := range []struct {
		domain   string
		approved bool
	}{
		{"legacy.test", true},
		{"agent-upgrade.test", false},
	} {
		var got bool
		if err := conn.QueryRow(`SELECT approved_by_operator FROM company_scope WHERE domain=$1`, tc.domain).Scan(&got); err != nil {
			t.Fatalf("%s: read approval: %v", tc.domain, err)
		}
		if got != tc.approved {
			t.Fatalf("%s approved=%v, want %v", tc.domain, got, tc.approved)
		}
	}
	// The one-time backfill flag is present, so a later boot skips the UPDATE.
	var flag string
	if err := conn.QueryRow(`SELECT value FROM settings WHERE key='company_scope_approved_backfill_v1'`).Scan(&flag); err != nil || flag != "done" {
		t.Fatalf("backfill flag = %q, %v; want done", flag, err)
	}
	// A fresh row defaults to unapproved when the caller does not set the flag.
	if _, err := conn.Exec(`INSERT INTO company_scope(company_id, kind, domain, raw)
		SELECT id, 'domain', 'default-rule.test', 'default-rule.test' FROM companies`); err != nil {
		t.Fatalf("insert default rule: %v", err)
	}
	var got bool
	if err := conn.QueryRow(`SELECT approved_by_operator FROM company_scope WHERE domain='default-rule.test'`).Scan(&got); err != nil || got {
		t.Fatalf("default approved_by_operator = %v, %v; want false", got, err)
	}
}

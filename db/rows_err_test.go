package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
)

// injectRowsErrDriver wraps the real pgx driver and makes the server_logs
// queries and the task_relations source-id queries yield one row and then a
// mid-stream error, so the callers must surface rows.Err().
type injectRowsErrDriver struct{ base driver.Driver }

func (d injectRowsErrDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &injectRowsErrConn{Conn: conn}, nil
}

type injectRowsErrConnector struct {
	driver driver.Driver
	dsn    string
}

func (c injectRowsErrConnector) Connect(context.Context) (driver.Conn, error) {
	return c.driver.Open(c.dsn)
}
func (c injectRowsErrConnector) Driver() driver.Driver { return c.driver }

type injectRowsErrConn struct{ driver.Conn }

func (c *injectRowsErrConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM server_logs") {
		return &injectRowsErrRows{cols: 5}, nil
	}
	if strings.HasPrefix(strings.TrimSpace(query), "SELECT source_task_id FROM task_relations") {
		return &injectRowsErrRows{cols: 1}, nil
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c *injectRowsErrConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *injectRowsErrConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

// Delegate argument conversion so pgx-only types (such as []int64 array
// parameters) still reach the real driver.
func (c *injectRowsErrConn) CheckNamedValue(nv *driver.NamedValue) error {
	return c.Conn.(driver.NamedValueChecker).CheckNamedValue(nv)
}

// injectRowsErrRows emits one scannable row, then reports a read failure.
type injectRowsErrRows struct {
	cols  int
	sent  bool
	after bool
}

func (r *injectRowsErrRows) Columns() []string {
	switch r.cols {
	case 1:
		return []string{"source_task_id"}
	default:
		return []string{"id", "created_at", "level", "tag", "text"}
	}
}
func (r *injectRowsErrRows) Close() error { return nil }

func (r *injectRowsErrRows) Next(dest []driver.Value) error {
	if !r.sent {
		r.sent = true
		if r.cols == 1 {
			dest[0] = int64(42)
		} else {
			dest[0] = int64(1)
			dest[1] = time.Now()
			dest[2] = "info"
			dest[3] = "test"
			dest[4] = "injected"
		}
		return nil
	}
	return errors.New("injected mid-stream read failure")
}

func openInjectRowsErrDB(t *testing.T) *DB {
	t.Helper()
	dsn := testDSN(t)
	// Open applies the schema and seeds before the wrapped driver is used, so
	// the archive paths have the real tables to work against.
	schemaDB, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { schemaDB.Close() })
	if err := schemaDB.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := schemaDB.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	sqlDB := sql.OpenDB(injectRowsErrConnector{
		driver: injectRowsErrDriver{base: stdlib.GetDefaultDriver()},
		dsn:    dsn,
	})
	t.Cleanup(func() { sqlDB.Close() })
	return &DB{sqlDB}
}

func TestRecentLogsReturnsMidStreamRowsError(t *testing.T) {
	d := openInjectRowsErrDB(t)
	logs, err := d.RecentLogs(10)
	if err == nil {
		t.Fatalf("RecentLogs dropped a mid-stream rows error, returned %d rows and nil", len(logs))
	}
}

func TestListLogsBeforeReturnsMidStreamRowsError(t *testing.T) {
	d := openInjectRowsErrDB(t)
	logs, err := d.ListLogsBefore(1000, 10)
	if err == nil {
		t.Fatalf("ListLogsBefore dropped a mid-stream rows error, returned %d rows and nil", len(logs))
	}
}

func TestQueueTaskArchiveReturnsSourceRowsError(t *testing.T) {
	d := openInjectRowsErrDB(t)
	task, err := d.CreateTask("rows.Err queue archive", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err == nil {
		t.Fatalf("QueueTaskArchive dropped a mid-stream source-relation rows error, returned %+v", archive)
	}
}

func TestSnapshotTaskArchiveReturnsSourceRowsError(t *testing.T) {
	d := openInjectRowsErrDB(t)
	task, err := d.CreateTask("rows.Err snapshot archive", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.snapshotTaskArchive(task.ID, nil)
	if err == nil {
		t.Fatalf("snapshotTaskArchive dropped a mid-stream source-relation rows error, returned %+v", snapshot)
	}
}

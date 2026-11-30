package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// getTaskNoRowsConnector serves every query with a driver error that wraps
// sql.ErrNoRows, the way a wrapping layer around QueryRow would. GetTask must
// recognise it as "not found" via errors.Is rather than by comparing strings.
type getTaskNoRowsConnector struct{}

func (getTaskNoRowsConnector) Connect(context.Context) (driver.Conn, error) {
	return getTaskNoRowsConn{}, nil
}
func (getTaskNoRowsConnector) Driver() driver.Driver { return getTaskNoRowsDriver{} }

type getTaskNoRowsDriver struct{}

func (getTaskNoRowsDriver) Open(string) (driver.Conn, error) { return getTaskNoRowsConn{}, nil }

type getTaskNoRowsConn struct{}

func (getTaskNoRowsConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (getTaskNoRowsConn) Close() error              { return nil }
func (getTaskNoRowsConn) Begin() (driver.Tx, error) { return nil, errors.New("begin not supported") }
func (getTaskNoRowsConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM tasks WHERE id=$1 AND deleted_at IS NULL") {
		return getTaskNoRowsRows{}, nil
	}
	return nil, fmt.Errorf("unexpected query: %s", query)
}

type getTaskNoRowsRows struct{}

func (getTaskNoRowsRows) Columns() []string { return []string{"id"} }
func (getTaskNoRowsRows) Close() error      { return nil }
func (getTaskNoRowsRows) Next([]driver.Value) error {
	return fmt.Errorf("query task: %w", sql.ErrNoRows)
}

func TestGetTaskWrappedErrNoRowsIsNotFound(t *testing.T) {
	sqlDB := sql.OpenDB(getTaskNoRowsConnector{})
	t.Cleanup(func() { sqlDB.Close() })
	d := &DB{sqlDB}

	task, err := d.GetTask(123)
	if err != nil {
		t.Fatalf("GetTask should treat a wrapped sql.ErrNoRows as not-found, got error %v", err)
	}
	if task != nil {
		t.Fatalf("GetTask should return nil task, got %+v", task)
	}
}

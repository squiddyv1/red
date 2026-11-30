package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGetRejectsLegacyPathsOutsideDataDir plants a sentinel just outside the
// traffic data dir. A database row whose legacy path is absolute or contains
// ".." must leave the legacy body unavailable instead of reading the sentinel.
func TestGetRejectsLegacyPathsOutsideDataDir(t *testing.T) {
	tr, dir := openTraffic(t)

	outside := t.TempDir()
	for name, content := range map[string]string{
		"request.http":  "OUTSIDE-REQUEST-SENTINEL",
		"response.http": "OUTSIDE-RESPONSE-SENTINEL",
	} {
		if err := os.WriteFile(filepath.Join(outside, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rel, err := filepath.Rel(dir, outside)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rel, "..") {
		t.Fatalf("test setup: %q does not escape %q", rel, dir)
	}

	for _, tc := range []struct{ name, path string }{
		{"dotdot", rel},
		{"absolute", outside},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "legacy-" + tc.name
			if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, "old.example.com", "GET", "/", "http://old.example.com/", 200, "text/html", 0, 0, tc.path); err != nil {
				t.Fatal(err)
			}
			req, resp, err := tr.Get(id)
			if err != nil {
				t.Fatalf("Get(%s) treated an unavailable legacy path as an error: %v", id, err)
			}
			if strings.Contains(req, "SENTINEL") || strings.Contains(resp, "SENTINEL") {
				t.Fatalf("Get(%s) read outside the data dir: req %q resp %q", id, clip(req, 200), clip(resp, 200))
			}
		})
	}
}

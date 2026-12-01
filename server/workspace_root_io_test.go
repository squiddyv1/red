package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// swapDirToSymlink returns a one-shot test hook that replaces dir with a
// symlink to target. It runs after the handler has resolved and validated the
// request path, which is exactly the race a validated-then-used host path
// leaves open.
func swapDirToSymlink(t *testing.T, dir, target string) func() {
	t.Helper()
	swapped := false
	return func() {
		if swapped {
			return
		}
		swapped = true
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove %s: %v", dir, err)
			return
		}
		mustSymlink(t, target, dir)
	}
}

func wsDo(t *testing.T, method, target string, h http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rr := httptest.NewRecorder()
	h(rr, req)
	return rr
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func swapParentToSymlink(t *testing.T, workDir, subName, target string) func() {
	t.Helper()
	swapped := false
	return func() {
		if swapped {
			return
		}
		swapped = true
		subPath := filepath.Join(workDir, subName)
		if err := os.RemoveAll(subPath); err != nil {
			t.Errorf("remove %s: %v", subPath, err)
			return
		}
		if err := os.Symlink(target, subPath); err != nil {
			t.Errorf("symlink %s -> %s: %v", subPath, target, err)
		}
	}
}

func TestWorkspaceWritePathTOCTOUSymlinkSwap(t *testing.T) {
	t.Run("wsWrite_parent_swapped_outside_root", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		outsideDir := filepath.Join(base, "outside")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapParentToSymlink(t, workDir, "sub", outsideDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doJSONReq(t, http.MethodPost, "/api/workspace/write",
			map[string]string{"path": "sub/escaped.txt", "content": "PWNED"}, s.wsWrite)
		if rr.Code == http.StatusOK {
			t.Fatalf("wsWrite succeeded across TOCTOU parent symlink swap: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(outsideDir, "escaped.txt")); !os.IsNotExist(err) {
			t.Fatalf("wsWrite wrote file outside workspace root: %s", filepath.Join(outsideDir, "escaped.txt"))
		}
	})

	t.Run("wsMkdir_parent_swapped_outside_root", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		outsideDir := filepath.Join(base, "outside")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapParentToSymlink(t, workDir, "sub", outsideDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doJSONReq(t, http.MethodPost, "/api/workspace/mkdir",
			map[string]string{"path": "sub/escaped-dir/nested"}, s.wsMkdir)
		if rr.Code == http.StatusOK {
			t.Fatalf("wsMkdir succeeded across TOCTOU parent symlink swap: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(outsideDir, "escaped-dir")); !os.IsNotExist(err) {
			t.Fatalf("wsMkdir created directory outside workspace root: %s", filepath.Join(outsideDir, "escaped-dir"))
		}
	})

	t.Run("wsUpload_parent_swapped_outside_root", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		outsideDir := filepath.Join(base, "outside")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapParentToSymlink(t, workDir, "sub", outsideDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doUploadReq(t, s, "sub", "escaped-upload.txt", "PWNED_UPLOAD")
		if rr.Code == http.StatusOK {
			t.Fatalf("wsUpload succeeded across TOCTOU parent symlink swap: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(outsideDir, "escaped-upload.txt")); !os.IsNotExist(err) {
			t.Fatalf("wsUpload wrote file outside workspace root: %s", filepath.Join(outsideDir, "escaped-upload.txt"))
		}
	})

	t.Run("wsWrite_parent_swapped_to_denied_subtree", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapParentToSymlink(t, workDir, "sub", caDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doJSONReq(t, http.MethodPost, "/api/workspace/write",
			map[string]string{"path": "sub/ca-overwrite.pem", "content": "EVIL_KEY"}, s.wsWrite)
		if rr.Code == http.StatusOK {
			t.Fatalf("wsWrite succeeded across TOCTOU swap to denied traffic/_ca: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(caDir, "ca-overwrite.pem")); !os.IsNotExist(err) {
			t.Fatalf("wsWrite wrote into denied traffic/_ca subtree")
		}
	})

	t.Run("wsUpload_parent_swapped_to_denied_subtree", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapParentToSymlink(t, workDir, "sub", caDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doUploadReq(t, s, "sub", "ca-upload.pem", "EVIL_KEY")
		if rr.Code == http.StatusOK {
			t.Fatalf("wsUpload succeeded across TOCTOU swap to denied traffic/_ca: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(caDir, "ca-upload.pem")); !os.IsNotExist(err) {
			t.Fatalf("wsUpload wrote into denied traffic/_ca subtree")
		}
	})

	t.Run("normal_write_mkdir_upload_succeed_inside_root", func(t *testing.T) {
		workDir := t.TempDir()
		s := newTestWorkspaceServer(workDir)

		rr := doJSONReq(t, http.MethodPost, "/api/workspace/mkdir",
			map[string]string{"path": "a/b"}, s.wsMkdir)
		if rr.Code != http.StatusOK {
			t.Fatalf("normal wsMkdir failed: %d (%s)", rr.Code, rr.Body.String())
		}

		rr = doJSONReq(t, http.MethodPost, "/api/workspace/write",
			map[string]string{"path": "a/b/hello.txt", "content": "HELLO"}, s.wsWrite)
		if rr.Code != http.StatusOK {
			t.Fatalf("normal wsWrite failed: %d (%s)", rr.Code, rr.Body.String())
		}
		if got, err := os.ReadFile(filepath.Join(workDir, "a", "b", "hello.txt")); err != nil || string(got) != "HELLO" {
			t.Fatalf("wsWrite file = %q (err=%v), want HELLO", got, err)
		}

		rr = doUploadReq(t, s, "a/b", "up.txt", "UPLOADED")
		if rr.Code != http.StatusOK {
			t.Fatalf("normal wsUpload failed: %d (%s)", rr.Code, rr.Body.String())
		}
		if got, err := os.ReadFile(filepath.Join(workDir, "a", "b", "up.txt")); err != nil || string(got) != "UPLOADED" {
			t.Fatalf("wsUpload file = %q (err=%v), want UPLOADED", got, err)
		}
	})
}

// TestWorkspaceReadRootConfined covers the read handler after the port to
// os.OpenRoot: a pre-planted symlink out of the data dir is refused, a parent
// swapped for an escaping symlink between validation and I/O is refused, and a
// normal file still reads.
func TestWorkspaceReadRootConfined(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	outsideDir := filepath.Join(base, "outside")
	mustWriteFile(t, filepath.Join(workDir, "sub", "plain.txt"), "PLAIN_READ")
	mustWriteFile(t, filepath.Join(outsideDir, "secret.txt"), "TOP_SECRET")
	s := newTestWorkspaceServer(workDir)

	t.Run("normal_file_reads", func(t *testing.T) {
		rr := wsDo(t, http.MethodGet, "/api/workspace/read?path="+url.QueryEscape("sub/plain.txt"), s.wsRead)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "PLAIN_READ") {
			t.Fatalf("wsRead normal file = %d (%s), want 200 with PLAIN_READ", rr.Code, rr.Body.String())
		}
	})

	t.Run("preplanted_outside_symlink_refused", func(t *testing.T) {
		mustSymlink(t, outsideDir, filepath.Join(workDir, "escape"))
		rr := wsDo(t, http.MethodGet, "/api/workspace/read?path="+url.QueryEscape("escape/secret.txt"), s.wsRead)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("wsRead pre-planted escaping symlink = %d (%s), want 400", rr.Code, rr.Body.String())
		}
		if strings.Contains(rr.Body.String(), "TOP_SECRET") {
			t.Fatal("wsRead leaked outside content through pre-planted symlink")
		}
	})

	t.Run("parent_swapped_to_outside_symlink_refused", func(t *testing.T) {
		wsBeforeIOHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), outsideDir)
		t.Cleanup(func() { wsBeforeIOHook = nil })

		rr := wsDo(t, http.MethodGet, "/api/workspace/read?path="+url.QueryEscape("sub/secret.txt"), s.wsRead)
		if strings.Contains(rr.Body.String(), "TOP_SECRET") {
			t.Fatal("wsRead leaked outside content across a symlink swap")
		}
		if rr.Code == http.StatusOK {
			t.Fatalf("wsRead read a file outside the data dir across a symlink swap: %d (%s)", rr.Code, rr.Body.String())
		}
	})
}

// TestWorkspaceListRootConfined covers the list handler after the port.
func TestWorkspaceListRootConfined(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	outsideDir := filepath.Join(base, "outside")
	mustWriteFile(t, filepath.Join(workDir, "sub", "plain.txt"), "PLAIN_LIST")
	mustWriteFile(t, filepath.Join(outsideDir, "outside-only.txt"), "TOP_SECRET")
	s := newTestWorkspaceServer(workDir)

	t.Run("normal_directory_lists", func(t *testing.T) {
		rr := wsDo(t, http.MethodGet, "/api/workspace/list?path="+url.QueryEscape("sub"), s.wsList)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "plain.txt") {
			t.Fatalf("wsList normal dir = %d (%s), want 200 with plain.txt", rr.Code, rr.Body.String())
		}
	})

	t.Run("root_lists", func(t *testing.T) {
		rr := wsDo(t, http.MethodGet, "/api/workspace/list?path=", s.wsList)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "sub") {
			t.Fatalf("wsList root = %d (%s), want 200 with sub", rr.Code, rr.Body.String())
		}
	})

	t.Run("preplanted_outside_symlink_refused", func(t *testing.T) {
		mustSymlink(t, outsideDir, filepath.Join(workDir, "escape"))
		rr := wsDo(t, http.MethodGet, "/api/workspace/list?path="+url.QueryEscape("escape"), s.wsList)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("wsList pre-planted escaping symlink = %d (%s), want 400", rr.Code, rr.Body.String())
		}
	})

	t.Run("parent_swapped_to_outside_symlink_refused", func(t *testing.T) {
		wsBeforeIOHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), outsideDir)
		t.Cleanup(func() { wsBeforeIOHook = nil })

		rr := wsDo(t, http.MethodGet, "/api/workspace/list?path="+url.QueryEscape("sub"), s.wsList)
		if strings.Contains(rr.Body.String(), "outside-only.txt") {
			t.Fatal("wsList leaked outside directory entries across a symlink swap")
		}
		if rr.Code == http.StatusOK {
			t.Fatalf("wsList listed a directory outside the data dir across a symlink swap: %d (%s)", rr.Code, rr.Body.String())
		}
	})
}

// TestWorkspaceDownloadRootConfined covers the download handler after the port
// to root.Open + http.ServeContent.
func TestWorkspaceDownloadRootConfined(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	outsideDir := filepath.Join(base, "outside")
	mustWriteFile(t, filepath.Join(workDir, "sub", "plain.txt"), "PLAIN_DOWNLOAD")
	mustWriteFile(t, filepath.Join(outsideDir, "secret.txt"), "TOP_SECRET")
	s := newTestWorkspaceServer(workDir)

	t.Run("normal_file_downloads", func(t *testing.T) {
		rr := wsDo(t, http.MethodGet, "/api/workspace/download?path="+url.QueryEscape("sub/plain.txt"), s.wsDownload)
		if rr.Code != http.StatusOK || rr.Body.String() != "PLAIN_DOWNLOAD" {
			t.Fatalf("wsDownload normal file = %d (%q), want 200 PLAIN_DOWNLOAD", rr.Code, rr.Body.String())
		}
		if cd := rr.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
			t.Fatalf("wsDownload missing attachment Content-Disposition: %q", cd)
		}
	})

	t.Run("preplanted_outside_symlink_refused", func(t *testing.T) {
		mustSymlink(t, outsideDir, filepath.Join(workDir, "escape"))
		rr := wsDo(t, http.MethodGet, "/api/workspace/download?path="+url.QueryEscape("escape/secret.txt"), s.wsDownload)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("wsDownload pre-planted escaping symlink = %d (%s), want 400", rr.Code, rr.Body.String())
		}
		if strings.Contains(rr.Body.String(), "TOP_SECRET") {
			t.Fatal("wsDownload leaked outside content through pre-planted symlink")
		}
	})

	t.Run("parent_swapped_to_outside_symlink_refused", func(t *testing.T) {
		wsBeforeIOHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), outsideDir)
		t.Cleanup(func() { wsBeforeIOHook = nil })

		rr := wsDo(t, http.MethodGet, "/api/workspace/download?path="+url.QueryEscape("sub/secret.txt"), s.wsDownload)
		if strings.Contains(rr.Body.String(), "TOP_SECRET") {
			t.Fatal("wsDownload leaked outside content across a symlink swap")
		}
		if rr.Code == http.StatusOK {
			t.Fatalf("wsDownload served a file outside the data dir across a symlink swap: %d (%s)", rr.Code, rr.Body.String())
		}
	})
}

// TestWorkspaceDeleteRootConfined covers the delete handler after the port to
// root.RemoveAll. A swapped parent previously made RemoveAll delete the symlink
// target outside the data dir.
func TestWorkspaceDeleteRootConfined(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	outsideDir := filepath.Join(base, "outside")
	mustWriteFile(t, filepath.Join(workDir, "sub", "inner", "inside.txt"), "INSIDE")
	mustWriteFile(t, filepath.Join(outsideDir, "inner", "victim.txt"), "KEEP_OUTSIDE")
	s := newTestWorkspaceServer(workDir)

	t.Run("normal_directory_deletes", func(t *testing.T) {
		mustWriteFile(t, filepath.Join(workDir, "normaldir", "file.txt"), "X")
		rr := wsDo(t, http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape("normaldir"), s.wsDelete)
		if rr.Code != http.StatusOK {
			t.Fatalf("wsDelete normal dir = %d (%s), want 200", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(workDir, "normaldir")); !os.IsNotExist(err) {
			t.Fatalf("wsDelete left the directory behind: %v", err)
		}
	})

	t.Run("preplanted_outside_symlink_refused", func(t *testing.T) {
		mustSymlink(t, outsideDir, filepath.Join(workDir, "escape"))
		rr := wsDo(t, http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape("escape"), s.wsDelete)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("wsDelete pre-planted escaping symlink = %d (%s), want 400", rr.Code, rr.Body.String())
		}
		if _, err := os.Stat(filepath.Join(outsideDir, "inner", "victim.txt")); err != nil {
			t.Fatalf("wsDelete removed outside data through pre-planted symlink: %v", err)
		}
	})

	t.Run("parent_swapped_to_outside_symlink_refused", func(t *testing.T) {
		wsBeforeIOHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), outsideDir)
		t.Cleanup(func() { wsBeforeIOHook = nil })

		rr := wsDo(t, http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape("sub/inner"), s.wsDelete)
		if _, err := os.Stat(filepath.Join(outsideDir, "inner", "victim.txt")); err != nil {
			t.Fatalf("wsDelete deleted outside data across a symlink swap: %v", err)
		}
		if rr.Code == http.StatusOK {
			t.Fatalf("wsDelete removed a directory outside the data dir across a symlink swap: %d (%s)", rr.Code, rr.Body.String())
		}
	})
}

// TestWorkspaceDeniedPrefixSwapRefused covers the intra-root TOCTOU found in
// review: root.Open/root.RemoveAll follow symlinks that stay inside
// cp.realRoot, so a parent swapped after wsResolveConfined to a denied subtree
// (traffic/_ca, traffic/_index, traffic/_blobs) would otherwise be followed and
// bypass workspacePathDenied. The real-directory verification in front of each
// root operation must refuse the swap.
func TestWorkspaceDeniedPrefixSwapRefused(t *testing.T) {
	newFixture := func(t *testing.T) (workDir, caDir string, s *Server) {
		t.Helper()
		workDir = t.TempDir()
		caDir = filepath.Join(workDir, "traffic", "_ca")
		mustWriteFile(t, filepath.Join(workDir, "sub", "inner", "file.txt"), "SUB")
		mustWriteFile(t, filepath.Join(caDir, "secret.txt"), "CA_SECRET")
		mustWriteFile(t, filepath.Join(caDir, "inner", "ca-victim.txt"), "CA_KEEP")
		return workDir, caDir, newTestWorkspaceServer(workDir)
	}

	t.Run("list_parent_swapped_to_denied_prefix_refused", func(t *testing.T) {
		workDir, _, s := newFixture(t)
		wsBeforeIOHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), filepath.Join("traffic", "_ca"))
		t.Cleanup(func() { wsBeforeIOHook = nil })

		rr := wsDo(t, http.MethodGet, "/api/workspace/list?path="+url.QueryEscape("sub"), s.wsList)
		if rr.Code == http.StatusOK {
			t.Fatalf("wsList listed a denied subtree across a symlink swap: %d (%s)", rr.Code, rr.Body.String())
		}
		if strings.Contains(rr.Body.String(), "secret.txt") {
			t.Fatal("wsList leaked traffic/_ca entries across a symlink swap")
		}
	})

	t.Run("read_parent_swapped_to_denied_prefix_refused", func(t *testing.T) {
		workDir, _, s := newFixture(t)
		wsBeforeIOHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), filepath.Join("traffic", "_ca"))
		t.Cleanup(func() { wsBeforeIOHook = nil })

		rr := wsDo(t, http.MethodGet, "/api/workspace/read?path="+url.QueryEscape("sub/secret.txt"), s.wsRead)
		if strings.Contains(rr.Body.String(), "CA_SECRET") {
			t.Fatal("wsRead leaked traffic/_ca content across a symlink swap")
		}
		if rr.Code == http.StatusOK {
			t.Fatalf("wsRead read a denied subtree across a symlink swap: %d (%s)", rr.Code, rr.Body.String())
		}
	})

	t.Run("download_parent_swapped_to_denied_prefix_refused", func(t *testing.T) {
		workDir, _, s := newFixture(t)
		wsBeforeIOHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), filepath.Join("traffic", "_ca"))
		t.Cleanup(func() { wsBeforeIOHook = nil })

		rr := wsDo(t, http.MethodGet, "/api/workspace/download?path="+url.QueryEscape("sub/secret.txt"), s.wsDownload)
		if strings.Contains(rr.Body.String(), "CA_SECRET") {
			t.Fatal("wsDownload leaked traffic/_ca content across a symlink swap")
		}
		if rr.Code == http.StatusOK {
			t.Fatalf("wsDownload served a denied subtree across a symlink swap: %d (%s)", rr.Code, rr.Body.String())
		}
	})

	t.Run("delete_parent_swapped_to_traffic_ca_refused", func(t *testing.T) {
		workDir, caDir, s := newFixture(t)
		wsBeforeIOHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), filepath.Join("traffic", "_ca"))
		t.Cleanup(func() { wsBeforeIOHook = nil })

		rr := wsDo(t, http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape("sub/inner"), s.wsDelete)
		if rr.Code == http.StatusOK {
			t.Fatalf("wsDelete removed a denied subtree across a symlink swap: %d (%s)", rr.Code, rr.Body.String())
		}
		if _, err := os.Stat(filepath.Join(caDir, "inner", "ca-victim.txt")); err != nil {
			t.Fatalf("wsDelete removed traffic/_ca data across a symlink swap: %v", err)
		}
	})
}

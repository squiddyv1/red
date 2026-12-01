package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func buildUploadMultipart(t *testing.T, field, filename, content string) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

// postChatUpload drives chatUpload with one file field and returns the recorder.
func postChatUpload(t *testing.T, s *Server, query, filename, content string) *httptest.ResponseRecorder {
	t.Helper()
	body, ctype := buildUploadMultipart(t, "file", filename, content)
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?"+query, body)
	req.Header.Set("Content-Type", ctype)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	return rec
}

// Replacing the session's uploads/ with a symlink that leaves the workspace must
// be refused with HTTP 500 and write nothing outside; a normal upload still
// saves inside uploads/.
func TestChatUploadRejectsSymlinkedUploadsDir(t *testing.T) {
	workDir := t.TempDir()
	outsideDir := t.TempDir()

	sessionID := "symtest"
	runDir := filepath.Join(workDir, "sessions", sessionID)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outsideDir, filepath.Join(runDir, "uploads"))

	s := &Server{m: &Manager{dir: workDir}}
	rec := postChatUpload(t, s, "scope=session&id="+sessionID, "pwn.txt", "SHOULD_NOT_ESCAPE")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("symlinked uploads dir: got HTTP %d (body=%s), want 500", rec.Code, rec.Body.String())
	}
	entries, err := os.ReadDir(outsideDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("file escaped outside the workspace through uploads/: %v", entries)
	}

	normalID := "normaltest"
	rec = postChatUpload(t, s, "scope=session&id="+normalID, "report.txt", "SAFE_UPLOAD_BODY")
	if rec.Code != http.StatusOK {
		t.Fatalf("normal upload: got HTTP %d (body=%s), want 200", rec.Code, rec.Body.String())
	}
	var resp struct {
		Attachments []chatAttachment `json:"attachments"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Attachments) != 1 || resp.Attachments[0].Name != "report.txt" || resp.Attachments[0].Path != "uploads/report.txt" {
		t.Fatalf("unexpected attachments: %+v", resp.Attachments)
	}
	expectedPath := filepath.Join(workDir, "sessions", normalID, "uploads", "report.txt")
	if resp.Attachments[0].Abs != expectedPath {
		t.Fatalf("Abs = %q, want %q", resp.Attachments[0].Abs, expectedPath)
	}
	raw, err := os.ReadFile(expectedPath)
	if err != nil || string(raw) != "SAFE_UPLOAD_BODY" {
		t.Fatalf("saved file mismatch: raw=%q err=%v", raw, err)
	}
}

// A dangling or live symlink planted at the destination name must be treated as
// taken: the upload gets a suffixed name and the link target stays untouched.
func TestChatUploadSkipsPlantedSymlinkName(t *testing.T) {
	workDir := t.TempDir()
	outsideDir := t.TempDir()
	target := filepath.Join(outsideDir, "victim.txt")
	if err := os.WriteFile(target, []byte("KEEP"), 0o644); err != nil {
		t.Fatal(err)
	}
	sessionID := "linktest"
	uploads := filepath.Join(workDir, "sessions", sessionID, "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, target, filepath.Join(uploads, "note.txt"))
	mustSymlink(t, filepath.Join(outsideDir, "missing"), filepath.Join(uploads, "dangling.txt"))

	s := &Server{m: &Manager{dir: workDir}}
	for _, name := range []string{"note.txt", "dangling.txt"} {
		rec := postChatUpload(t, s, "scope=session&id="+sessionID, name, "BODY")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: got HTTP %d (body=%s), want 200", name, rec.Code, rec.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(uploads, name)); err != nil {
			t.Fatalf("%s: planted link disappeared: %v", name, err)
		}
	}
	if raw, err := os.ReadFile(target); err != nil || string(raw) != "KEEP" {
		t.Fatalf("upload followed the planted symlink: raw=%q err=%v", raw, err)
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "missing")); !os.IsNotExist(err) {
		t.Fatalf("upload wrote through a dangling symlink: %v", err)
	}
	if _, err := os.Stat(filepath.Join(uploads, "note-1.txt")); err != nil {
		t.Fatalf("upload did not take the first free suffix: %v", err)
	}
}

// The name search must give up on a name the filesystem rejects instead of
// trying every suffix, and it must stop after maxUploadNameTries taken names.
func TestChatUploadNameSearchIsBounded(t *testing.T) {
	workDir := t.TempDir()
	s := &Server{m: &Manager{dir: workDir}}
	rec := postChatUpload(t, s, "scope=session&id=bounded", strings.Repeat("a", 300)+".txt", "x")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("overlong name: got HTTP %d (body=%s), want 500", rec.Code, rec.Body.String())
	}

	uploads := filepath.Join(workDir, "sessions", "full", "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxUploadNameTries; i++ {
		name := "note.txt"
		if i > 0 {
			name = "note-" + strconv.Itoa(i) + ".txt"
		}
		if err := os.WriteFile(filepath.Join(uploads, name), []byte("taken"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rec = postChatUpload(t, s, "scope=session&id=full", "note.txt", "x")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("exhausted suffix search: got HTTP %d (body=%s), want 500", rec.Code, rec.Body.String())
	}
}

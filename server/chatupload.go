package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	// maxChatUpload caps a single chat-attachment upload request (memory + spill).
	maxChatUpload = 128 << 20 // 128 MiB
	// maxUploadNameTries bounds the name-1, name-2, … search. An Lstat error that
	// is not "not exist" (a name the filesystem rejects, e.g. one over the name
	// limit) must stop the search instead of spinning.
	maxUploadNameTries = 10000
)

// safeChatID guards the {id} path segment against traversal — task ids are numeric,
// session ids are alnum/_/- ; anything with "/" or ".." is rejected.
var safeChatID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// chatAttachment is one uploaded file as the frontend + agent see it. Path is relative
// to the chat's working dir (e.g. "uploads/report.txt"), which is the agent's CWD, so
// it can Read/Bash the file directly; Name/Size drive the UI card.
type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Abs is the absolute on-disk path (m.dir is already absolute). For pre-task staging
	// (scope=staging) the frontend uses it to write the prompt into the description; task/session use composeAgentMessage, which builds the path in the backend.
	Abs string `json:"abs,omitempty"`
}

// chatUpload implements method-1 file support: it saves one or more files into a chat's
// working dir under uploads/, so the agent opens them with its existing Read/Bash tools
// and the sent message carries their paths. No LLM-layer change, no multimodal.
//
// POST /api/chat/upload?scope=task|session|staging&id=<id>, multipart field "file"
// (repeatable). Returns {attachments:[{name,path,size,abs}]}. Target dir mirrors the
// agent CWD layout:
//
//	scope=task    → <workDir>/tasks/<id>/uploads/
//	scope=session → <workDir>/sessions/<id>/uploads/
//	scope=staging → <workDir>/drafts/<id>/uploads/   (pre-task staging: the task has no ID yet;
//	                files land here first and the frontend writes their abs paths into the task description)
//
// Every write runs through os.OpenRoot(s.m.dir): an exec process that owns the
// workspace can plant a symlink for the uploads/ directory or a destination name,
// so the directory components must be real directories and each file is created
// with O_EXCL, which never follows a link at the final component.
func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	var sub string
	taskScoped := false
	switch r.URL.Query().Get("scope") {
	case "task":
		sub = "tasks"
		taskScoped = true
	case "session":
		sub = "sessions"
	case "staging":
		sub = "drafts"
	default:
		writeErr(w, 400, "scope must be task / session / staging")
		return
	}
	id := r.URL.Query().Get("id")
	if !safeChatID.MatchString(id) {
		writeErr(w, 400, "invalid id")
		return
	}
	if taskScoped {
		if s.m.ResolveTask(id) == nil {
			writeErr(w, 404, "task not found")
			return
		}
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, http.StatusConflict, "Task is being deleted; cannot upload attachments")
			return
		}
		defer s.engine.decInflight(id)
	}
	base := filepath.Join(s.m.dir, sub, id) // uploads/ goes here
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		writeErr(w, 500, "failed to open workspace root: "+err.Error())
		return
	}
	defer root.Close()
	relBase, err := filepath.Rel(s.m.dir, base)
	if err != nil || relBase == "." || relBase == ".." || strings.HasPrefix(relBase, ".."+string(filepath.Separator)) || filepath.IsAbs(relBase) {
		writeErr(w, 500, "invalid upload base directory")
		return
	}
	relDir := filepath.Join(relBase, "uploads")
	if err := ensureRootRealDir(root, relDir, 0o755); err != nil {
		writeErr(w, 500, "failed to create directory: "+err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse the upload or size limit exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	out := make([]chatAttachment, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		finalName, err := saveRootChatUpload(root, relDir, name, hdr)
		if err != nil {
			writeErr(w, 500, "Save failed: "+err.Error())
			return
		}
		abs := filepath.Join(base, "uploads", finalName)
		out = append(out, chatAttachment{Name: finalName, Path: "uploads/" + finalName, Size: hdr.Size, Abs: abs})
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

// saveRootChatUpload picks a free name under root/relDir via root.Lstat and
// writes the uploaded stream with O_CREATE|O_EXCL, which refuses an existing
// entry (including a dangling symlink) and so cannot follow a planted link or
// clobber a prior attachment. A failed copy removes the partial file.
func saveRootChatUpload(root *os.Root, relDir, name string, hdr *multipart.FileHeader) (string, error) {
	relPath, finalName, err := uniqueRootUploadPath(root, relDir, name)
	if err != nil {
		return "", err
	}
	src, err := hdr.Open()
	if err != nil {
		return "", err
	}
	defer src.Close()
	out, err := root.OpenFile(relPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, src); err != nil {
		_ = out.Close()
		_ = root.Remove(relPath)
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = root.Remove(relPath)
		return "", err
	}
	return finalName, nil
}

// uniqueRootUploadPath returns relDir/name, or relDir/name-1, … when the name is
// already taken, so re-uploading the same filename never clobbers a prior
// attachment. A symlink counts as taken. Any other Lstat error stops the search,
// and it also stops after maxUploadNameTries existing suffixes.
func uniqueRootUploadPath(root *os.Root, relDir, name string) (relPath, finalName string, err error) {
	if ok, err := rootUploadPathFree(root, filepath.Join(relDir, name)); err != nil {
		return "", "", err
	} else if ok {
		return filepath.Join(relDir, name), name, nil
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= maxUploadNameTries; i++ {
		candName := fmt.Sprintf("%s-%d%s", stem, i, ext)
		candRel := filepath.Join(relDir, candName)
		ok, err := rootUploadPathFree(root, candRel)
		if err != nil {
			return "", "", err
		}
		if ok {
			return candRel, candName, nil
		}
	}
	return "", "", fmt.Errorf("no free name for upload %q", name)
}

// rootUploadPathFree reports whether relPath can be created: only a missing name
// (not even a dangling symlink) is free. Other errors are returned so the caller
// stops instead of retrying the name forever.
func rootUploadPathFree(root *os.Root, relPath string) (bool, error) {
	_, err := root.Lstat(relPath)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

// composeAgentMessage appends an attachment manifest to the user's message so the agent
// knows which files were uploaded and where to Read them. baseDir is the agent's working
// dir (its CWD); we emit ABSOLUTE paths (baseDir + relative) so the agent can Read/Bash
// them unambiguously regardless of how it interprets relative paths.
func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("\n\n[User-uploaded attachments] (absolute paths; use Read/Bash to view them):")
	for _, a := range atts {
		fmt.Fprintf(&b, "\n- %s (%s)", filepath.Join(baseDir, a.Path), humanBytes(a.Size))
	}
	return b.String()
}

// userActivityWithAttachments builds the persisted 'user' activity. With attachments,
// Detail holds JSON {text, attachments} so the transcript renders text + attachment
// cards; Summary stays the plain text (the list payload omits Detail, lazy-loaded).
func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": atts})
		a.Detail = string(blob)
	}
	return a
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

const askOperatorMaxImage = 10 << 20

var askOperatorImageExt = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".gif": true}

// toolAskOperator lets a worker formally request operator input (captcha, OTP,
// 2FA, a decision): the question and an optional screenshot land in the intent's
// transcript as a user-role turn with an attachment card, and the intent pauses.
// The operator replies through the existing message-to-worker flow; the reply
// resumes the run with the answer as the next input (#41).
func (s *Server) toolAskOperator() actool.CoreTool {
	return wrTool("ask_operator",
		"Ask the human operator for input you cannot obtain yourself (a captcha solution, an email/SMS OTP code, a 2FA answer, a decision, or an action only they can perform). The question appears in this intent's chat for the operator, optionally with a screenshot, and this intent then pauses; the operator's reply resumes this run with the answer as your next input. Ask precisely, and only when you are genuinely blocked. When the block is environmental (a sandboxed or filtered network path, a missing binary or key, a proxy or TLS failure this runtime cannot fix), do not retry or work around it: include in the question the exact single command the operator should run in their own terminal, as one copy-pastable line, plus what to paste back, then wait.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"question": map[string]any{
					"type":        "string",
					"description": "What you need from the operator, precisely (e.g. 'enter the 6-digit code sent to x@y', 'solve the captcha in the attached screenshot'). For environmental blocks: the exact single command they should run in their own terminal (one line, copy-pastable) and what to paste back.",
				},
				"image_path": map[string]any{
					"type":        "string",
					"description": "Optional path to a screenshot (png/jpg/jpeg/webp/gif, max 10MB) inside this task's working directory, e.g. the browser_take_screenshot output. It is copied into the task uploads and shown to the operator.",
				},
			},
			"required": []any{"question"},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Question  string `json:"question"`
				ImagePath string `json:"image_path"`
			}
			_ = json.Unmarshal(in, &req)
			q := strings.TrimSpace(req.Question)
			if q == "" {
				return actool.Errorf("Error: question is required"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID == 0 || ri.IntentID == 0 {
				return actool.Errorf("Error: ask_operator can only be used inside a worker intent run"), nil
			}
			// This run saw the sandbox deny one or more targets. If the operator has
			// already approved all of them in Task Scope, there is nothing to wait
			// for: tell the worker to retry instead of pausing for nothing.
			denied := agent.ScopeDenialsFrom(ctx)
			if len(denied) > 0 {
				if pol := agent.EgressPolicyForRun(ctx); pol != nil {
					approved := true
					for _, host := range denied {
						if !pol.Permits(host) {
							approved = false
							break
						}
					}
					if approved {
						return actool.Text(fmt.Sprintf("Task Scope already permits %s: the earlier egress denial is stale. Retry the command or WebFetch now.", strings.Join(denied, ", "))), nil
					}
				}
			}
			taskID := fmt.Sprintf("%d", ri.TaskID)
			t := s.m.ResolveTask(taskID)
			if t == nil {
				return actool.Errorf("Error: task not found"), nil
			}
			att, err := stageAskOperatorImage(s.m.dir, taskID, req.ImagePath)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			text := "OPERATOR INPUT REQUESTED: " + q + " (this intent is pausing; reply here to resume it with your answer)"
			act := userActivityWithAttachments("worker", text, att)
			if len(denied) > 0 {
				// Tag the wait so a Task Scope write can reopen this intent, but only
				// while it stays the newest operator-input turn (a later captcha/OTP
				// question must never be auto-resumed by a scope edit).
				if meta, err := json.Marshal(map[string]any{"awaiting": "task_scope", "hosts": denied}); err == nil {
					act.Metadata = meta
				}
			}
			node := ri.IntentID
			act.NodeID = &node
			s.engine.emitActivity(t, act)
			reason := firstLine(q, 120)
			// Request the pause instead of cancelling this run: the tool result stays a
			// normal success and runIntent settles running→paused with the reason after
			// Execute returns. Cancelling from inside the tool marked this result
			// "tool execution interrupted", so the resumed model thought its question
			// had failed and asked again.
			if pauseReq := agent.PauseRequestFrom(ctx); pauseReq != nil {
				pauseReq.Request(reason)
				return actool.Text("Question delivered to the operator. This intent is pausing now; do not call any more tools. The operator's reply will resume this run and arrive as your next input."), nil
			}
			// Fallback for a run wired without a per-run pause request (older callers,
			// direct tool tests): the control API pauses by cancelling. The question is
			// already recorded either way.
			if _, err := s.applyIntentControl(context.Background(), t, ri.IntentID, "pause", reason, ""); err != nil {
				return actool.Errorf("Error: question delivered but pausing the intent failed: " + err.Error()), nil
			}
			return actool.Text("Question delivered to the operator. This intent is pausing now; do not call any more tools. The operator's reply will resume this run and arrive as your next input."), nil
		})
}

// askOperatorImageRel maps image_path onto a path relative to the task root.
// Relative paths resolve from taskDir (the agent CWD). An absolute path must be
// inside taskDir. ".." segments, paths outside the task directory and non-images
// are refused.
func askOperatorImageRel(taskDir, src string) (string, error) {
	src = strings.TrimSpace(src)
	ext := strings.ToLower(filepath.Ext(src))
	if !askOperatorImageExt[ext] {
		return "", fmt.Errorf("image_path must be a png/jpg/jpeg/webp/gif file, got %q", filepath.Base(src))
	}
	for _, el := range strings.Split(filepath.ToSlash(src), "/") {
		if el == ".." {
			return "", fmt.Errorf("image_path must stay inside the task working directory")
		}
	}
	var rel string
	if filepath.IsAbs(src) {
		r, err := filepath.Rel(taskDir, filepath.Clean(src))
		if err != nil {
			return "", fmt.Errorf("image_path must stay inside the task working directory")
		}
		rel = r
	} else {
		rel = filepath.Clean(src)
	}
	if !filepath.IsLocal(rel) {
		return "", fmt.Errorf("image_path must stay inside the task working directory")
	}
	return rel, nil
}

// askOperatorRejectSymlinks refuses a symlink in any component of rel below the
// task root. os.Root follows links that stay inside the root, so a link from
// one task directory to another (or to a run directory) would otherwise be read.
func askOperatorRejectSymlinks(root *os.Root, rel string) error {
	parts := strings.Split(rel, string(filepath.Separator))
	prefix := parts[0]
	for i, part := range parts {
		if i > 0 {
			prefix = filepath.Join(prefix, part)
		}
		info, err := root.Lstat(prefix)
		if err != nil {
			return fmt.Errorf("image not readable")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("image_path must stay inside the task working directory")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("image not readable")
		}
	}
	return nil
}

// openAskOperatorImage opens rel under the task root and requires the opened file
// to be the regular file lst describes. The root refuses a path outside the task
// and a symlink that leaves it; Lstat does not follow the last component.
func openAskOperatorImage(root *os.Root, rel string, lst os.FileInfo) (*os.File, error) {
	if !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("image_path must be a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(lst, opened) {
		f.Close()
		return nil, fmt.Errorf("image changed while it was read")
	}
	return f, nil
}

// askOperatorUploadsRoot returns tasks/<id>/uploads as a root anchored at the
// task directory. A symlink or anything else that is not a directory is refused:
// the copy would be written through it.
func askOperatorUploadsRoot(taskRoot *os.Root) (*os.Root, error) {
	if err := taskRoot.Mkdir("uploads", 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := taskRoot.Lstat("uploads")
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("the task uploads directory is not a directory")
	}
	uploads, err := taskRoot.OpenRoot("uploads")
	if err != nil {
		return nil, fmt.Errorf("the task uploads directory is not a directory")
	}
	return uploads, nil
}

// stageAskOperatorImage copies the referenced image into the task's uploads dir
// (the same place chat uploads land, so the transcript attachment card resolves)
// and returns the attachment descriptor. Empty src returns no attachment.
func stageAskOperatorImage(dataDir, taskID, src string) ([]chatAttachment, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, nil
	}
	taskRel := filepath.Join("tasks", taskID)
	// Every lookup is anchored at the task directory: a directory swapped for a
	// symlink cannot leave the task.
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	defer dataRoot.Close()
	info, err := dataRoot.Lstat(taskRel)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("image not readable")
	}
	taskRoot, err := dataRoot.OpenRoot(taskRel)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	defer taskRoot.Close()
	rel, err := askOperatorImageRel(filepath.Join(dataDir, taskRel), src)
	if err != nil {
		return nil, err
	}
	if err := askOperatorRejectSymlinks(taskRoot, rel); err != nil {
		return nil, err
	}
	st, err := taskRoot.Lstat(rel)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("image not readable")
	}
	if st.Size() > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(st.Size()))
	}
	in, err := openAskOperatorImage(taskRoot, rel, st)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	uploads, err := askOperatorUploadsRoot(taskRoot)
	if err != nil {
		return nil, err
	}
	defer uploads.Close()
	ext := strings.ToLower(filepath.Ext(rel))
	name := fmt.Sprintf("ask-operator-%d%s", time.Now().UnixNano(), ext)
	out, err := uploads.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = out.Close()
			_ = uploads.Remove(name)
		}
	}()
	n, err := io.Copy(out, io.LimitReader(in, askOperatorMaxImage+1))
	if err != nil {
		return nil, err
	}
	if n > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(n))
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	committed = true
	return []chatAttachment{{Name: name, Path: "uploads/" + name, Size: n}}, nil
}

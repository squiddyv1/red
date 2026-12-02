package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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

// resolveAskOperatorImage maps image_path onto a regular file inside taskDir.
// Relative paths are resolved from the task working directory (the agent CWD).
// ".." segments, paths that EvalSymlinks outside taskDir, and non-images are
// refused: the tool used to open any readable image on the host.
func resolveAskOperatorImage(taskDir, src string) (string, error) {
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
	if !filepath.IsAbs(src) {
		src = filepath.Join(taskDir, src)
	}
	realRoot, err := filepath.EvalSymlinks(taskDir)
	if err != nil {
		return "", fmt.Errorf("image not readable")
	}
	real, err := filepath.EvalSymlinks(src)
	if err != nil {
		return "", fmt.Errorf("image not readable")
	}
	rel, err := filepath.Rel(realRoot, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("image_path must stay inside the task working directory")
	}
	return real, nil
}

// stageAskOperatorImage copies the referenced image into the task's uploads dir
// (the same place chat uploads land, so the transcript attachment card resolves)
// and returns the attachment descriptor. Empty src returns no attachment.
func stageAskOperatorImage(dataDir, taskID, src string) ([]chatAttachment, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, nil
	}
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	resolved, err := resolveAskOperatorImage(taskDir, src)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("image_path must be a regular file")
	}
	if st.Size() > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(st.Size()))
	}
	dir := filepath.Join(taskDir, "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(resolved))
	name := fmt.Sprintf("ask-operator-%d%s", time.Now().Unix(), ext)
	in, err := os.Open(resolved)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	defer in.Close()
	out, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return nil, err
	}
	return []chatAttachment{{Name: name, Path: "uploads/" + name, Size: st.Size()}}, nil
}

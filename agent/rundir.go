package agent

import (
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Run directories. Every agent works in a directory under the data directory:
// tasks/<taskID> for the main agent and the planner, tasks/<taskID>/i<intentID> for
// a worker, sessions/<sessionID> for a chat. With the executor privilege drop active
// (server/execpriv.go) the server shares each of them with the executor group at
// creation, so the agent's shell — which runs as the executor — can write there
// while the directories around them stay root-only. Without the drop the hook is
// nil and creation is a plain MkdirAll, as before.

// runDirMaker creates a run directory below the data directory with the ownership
// the server wants. The server sets it when agent processes run as the executor;
// nil keeps a plain MkdirAll.
var runDirMaker func(base, leaf string) error

// SetRunDirMaker sets how run directories are created. Call it before any agent runs.
func SetRunDirMaker(f func(base, leaf string) error) { runDirMaker = f }

// makeRunDir creates the run directory leaf below base. Best-effort — on failure,
// writes fail the same way an unwritable CWD would.
func makeRunDir(base, leaf string) {
	if runDirMaker == nil {
		_ = os.MkdirAll(leaf, 0o755)
		return
	}
	if err := runDirMaker(base, leaf); err != nil {
		log.Printf("[agent] run directory %s: %v", leaf, err)
	}
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 → task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>".
func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	makeRunDir(base, dir)
	return dir
}

// EnsureRunDir is ensureRunDir for the server, which places the main agent's
// uploads in its run directory.
func EnsureRunDir(base string, taskID, intentID int64) string {
	return ensureRunDir(base, taskID, intentID)
}

// EnsureSessionDir creates the chat run directory <base>/sessions/<sessionID> the
// way ensureRunDir creates a task one, and returns it.
func EnsureSessionDir(base, sessionID string) string {
	dir := filepath.Join(base, "sessions", sessionID)
	makeRunDir(base, dir)
	return dir
}

// IsRunDirName reports whether name is a run directory inside a task directory:
// "main" or "i<intentID>". The current layout uses the task directory itself for
// the main agent, so this covers both shapes.
func IsRunDirName(name string) bool {
	if name == "main" {
		return true
	}
	digits, ok := strings.CutPrefix(name, "i")
	if !ok || digits == "" {
		return false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

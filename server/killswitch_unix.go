//go:build unix

package server

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// procEntry is one process from the /proc table. Only the fields the kill scan
// needs are kept: identity, parent/group, state, the four UID fields, the
// working directory and the task the start environment names.
type procEntry struct {
	pid  int
	ppid int
	pgrp int
	stat string
	uids []int
	cwd  string // working directory, "" when unreadable
	task string // value of agent.ExecTaskEnv in the start environment, or ""
}

// readProcTable reads /proc directly. Nothing here trusts agent-writable state
// (no pid files, no marker files in the workspace), so a daemon cannot hide by
// rewriting its own bookkeeping.
func readProcTable() []procEntry {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := make([]procEntry, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 1 {
			continue
		}
		statRaw, err := os.ReadFile(filepath.Join("/proc", name, "stat"))
		if err != nil {
			continue
		}
		s := string(statRaw)
		rparen := strings.LastIndexByte(s, ')')
		if rparen < 0 || rparen+2 >= len(s) {
			continue
		}
		fields := strings.Fields(s[rparen+2:])
		if len(fields) < 3 {
			continue
		}
		ppid, err1 := strconv.Atoi(fields[1])
		pgrp, err2 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil {
			continue
		}
		pe := procEntry{pid: pid, ppid: ppid, pgrp: pgrp, stat: fields[0]}
		if cwd, err := os.Readlink(filepath.Join("/proc", name, "cwd")); err == nil {
			pe.cwd = cwd
		}
		if envRaw, err := os.ReadFile(filepath.Join("/proc", name, "environ")); err == nil {
			for _, kv := range strings.Split(string(envRaw), "\x00") {
				if v, ok := strings.CutPrefix(kv, agent.ExecTaskEnv+"="); ok {
					pe.task = v
					break
				}
			}
		}
		if statusRaw, err := os.ReadFile(filepath.Join("/proc", name, "status")); err == nil {
			for _, line := range strings.Split(string(statusRaw), "\n") {
				if strings.HasPrefix(line, "Uid:") {
					for _, uf := range strings.Fields(line[4:]) {
						if u, err := strconv.Atoi(uf); err == nil {
							pe.uids = append(pe.uids, u)
						}
					}
					break
				}
			}
		}
		out = append(out, pe)
	}
	return out
}

func (p procEntry) isZombie() bool {
	return p.stat == "Z" || p.stat == "X"
}

// findLocalTaskPIDs returns every live descendant of this process that belongs
// to the task: a descendant that names the task in its environment
// (agent.ExecTaskEnv, set by the planner and the worker) or whose working
// directory is inside taskDir, and every descendant of such a process (a
// `setsid`/`nohup` escape keeps its parent link or is reparented to us by the
// subreaper, so the walk still reaches it). The first process down the tree
// that names a task decides the owner of its whole subtree, through the
// environment first and the working directory otherwise: a child of task A that
// changes into task B's directory stays A's.
//
// Upstream also matched any descendant in a different process group. Red runs
// every task's shells as children of this one process without a per-task UID or
// sandbox, and Norma puts each shell in its own group, so that rule would kill
// the other running tasks' commands when one task is paused. Matching by the
// task name and directory keeps the kill to the paused task.
func findLocalTaskPIDs(taskDir string) []int {
	self := os.Getpid()
	procs := readProcTable()
	if len(procs) == 0 {
		return nil
	}

	children := make(map[int][]procEntry, len(procs))
	for _, p := range procs {
		children[p.ppid] = append(children[p.ppid], p)
	}

	cleanTaskDir := ""
	taskID := ""
	if strings.TrimSpace(taskDir) != "" {
		if abs, err := filepath.Abs(taskDir); err == nil {
			cleanTaskDir = abs
			taskID = filepath.Base(abs)
		}
	}
	// owner is "mine", "other" or "" (not decided yet), inherited by the
	// subtree of the first process that names a task.
	ownerOf := func(ch procEntry) string {
		if ch.task != "" {
			if taskID != "" && ch.task == taskID {
				return "mine"
			}
			return "other"
		}
		if cleanTaskDir == "" {
			return ""
		}
		if ch.cwd == cleanTaskDir || strings.HasPrefix(ch.cwd, cleanTaskDir+string(filepath.Separator)) {
			return "mine"
		}
		return ""
	}
	var matched []int
	seen := map[int]bool{}
	var walk func(parent int, owner string)
	walk = func(parent int, owner string) {
		for _, ch := range children[parent] {
			if ch.pid == self || seen[ch.pid] {
				continue
			}
			seen[ch.pid] = true
			chOwner := owner
			if chOwner == "" {
				chOwner = ownerOf(ch)
			}
			if chOwner == "mine" && !ch.isZombie() {
				matched = append(matched, ch.pid)
			}
			walk(ch.pid, chOwner)
		}
	}
	walk(self, "")
	return matched
}

// KillLocalTaskProcesses terminates the local processes of one task tree,
// including setsid/nohup escapes and double-forked daemons, by scanning /proc
// without trusting agent-writable state. SIGTERM first, then SIGKILL until the
// tree is empty, well inside the pause SLA.
func KillLocalTaskProcesses(taskDir string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	selfPGID := syscall.Getpgrp()
	// cancelExec runs before this call and may still be reparenting children;
	// give the tree one short moment to become visible.
	pids := findLocalTaskPIDs(taskDir)
	if len(pids) == 0 {
		time.Sleep(40 * time.Millisecond)
		pids = findLocalTaskPIDs(taskDir)
		if len(pids) == 0 {
			return nil
		}
	}
	for _, pid := range pids {
		if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
		}
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(findLocalTaskPIDs(taskDir)) == 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}

	for round := 0; round < 15; round++ {
		rem := findLocalTaskPIDs(taskDir)
		if len(rem) == 0 {
			return nil
		}
		for _, pid := range rem {
			if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if rem := findLocalTaskPIDs(taskDir); len(rem) > 0 {
		return errors.New("some local task processes survived SIGKILL")
	}
	return nil
}

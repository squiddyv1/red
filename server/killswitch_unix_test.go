//go:build linux

package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestKillLocalTaskProcesses proves the local kill switch (upstream e3a54ef3,
// adapted without the sandbox executor uid): on pause/delete it terminates the
// task's process tree — a setsid escape and a same-group child whose cwd is the
// task workspace — and leaves an unrelated process alone.
func TestKillLocalTaskProcesses(t *testing.T) {
	enableLocalKillSubreaper()
	taskDir := filepath.Join(t.TempDir(), "tasks", "42")
	otherDir := t.TempDir()
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}

	start := func(dir string, setsid bool) *exec.Cmd {
		t.Helper()
		cmd := exec.Command("sleep", "60")
		cmd.Dir = dir
		if setsid {
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start helper: %v", err)
		}
		return cmd
	}

	escaped := start(taskDir, true)    // own process group: a setsid/nohup escape
	workspace := start(taskDir, false) // inherited group, cwd inside the task dir
	unrelated := start(otherDir, false)
	otherTask := start(otherDir, true) // another task's shell: its own group, cwd outside this task
	t.Cleanup(func() {
		for _, cmd := range []*exec.Cmd{escaped, workspace, unrelated, otherTask} {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	done := func(cmd *exec.Cmd) <-chan struct{} {
		ch := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(ch)
		}()
		return ch
	}
	escapedDone, workspaceDone := done(escaped), done(workspace)

	if err := KillLocalTaskProcesses(taskDir); err != nil {
		t.Fatalf("KillLocalTaskProcesses: %v", err)
	}
	for name, ch := range map[string]<-chan struct{}{"escaped": escapedDone, "workspace": workspaceDone} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s process survived the task kill switch", name)
		}
	}
	if err := otherTask.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("kill switch terminated another task's own-group process: %v", err)
	}
	if err := unrelated.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("kill switch terminated an unrelated same-group process: %v", err)
	}
}

// A task process that leaves the task directory (cd /; setsid daemon) is still
// selected through the ARTEX_EXEC_TASK variable the planner and the worker put
// in every Bash environment, and another task's process is left alone.
func TestKillLocalTaskProcessesMatchesExecTaskEnv(t *testing.T) {
	enableLocalKillSubreaper()
	taskDir := filepath.Join(t.TempDir(), "tasks", "42")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	start := func(envValue string) *exec.Cmd {
		t.Helper()
		cmd := exec.Command("sleep", "60")
		cmd.Dir = "/"
		cmd.Env = append(os.Environ(), "ARTEX_EXEC_TASK="+envValue)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start helper: %v", err)
		}
		return cmd
	}
	mine := start("42")
	other := start("43")
	t.Cleanup(func() {
		for _, cmd := range []*exec.Cmd{mine, other} {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	done := make(chan struct{})
	go func() {
		_ = mine.Wait()
		close(done)
	}()
	if err := KillLocalTaskProcesses(taskDir); err != nil {
		t.Fatalf("KillLocalTaskProcesses: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a process named by ARTEX_EXEC_TASK survived the task kill switch")
	}
	if err := other.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("kill switch terminated another task's process: %v", err)
	}
}

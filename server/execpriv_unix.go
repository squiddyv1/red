//go:build unix

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/agent"
	"golang.org/x/sys/unix"
)

// Environment names the shims read. They carry no secret: the executor id, the real
// bash path and the executor's home directory. The constants live in agent_env.go
// with the rest of the agent-environment shim.

// execHomeDir is the executor's home under the data directory. The server's HOME
// (/root in the image) is not writable for the executor, so caches of npm, go, pip,
// bbot or Playwright would fail there.
const execHomeDir = "exec-home"

func execPrivilegeSupported() bool { return true }

func serverIsRoot() bool { return os.Geteuid() == 0 }

// applyExecCredential runs c as the executor identity. The server's own children
// (custom tools) use it directly; the Norma children go through the shims. Call it
// after c.Env is set: it points HOME and XDG_CACHE_HOME at the executor's home.
func applyExecCredential(c *exec.Cmd, p ExecPrivilege) {
	if !p.Enabled {
		return
	}
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Credential = &syscall.Credential{Uid: p.UID, Gid: p.GID, Groups: []uint32{p.GID}}
	if home := execHomeEnv(); home != nil {
		if c.Env == nil {
			c.Env = os.Environ()
		}
		c.Env = append(c.Env, home...) // later entries win in exec.Cmd
	}
}

// execHomeEnv returns HOME and XDG_CACHE_HOME for an executor process, or nil when
// PrepareExecPrivilege has not set up the home.
func execHomeEnv() []string {
	home := os.Getenv(envExecHome)
	if home == "" {
		return nil
	}
	return []string{"HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(home, ".cache")}
}

// prepareExecHome creates the executor's home, owned by the executor, and records
// its path for the shims and applyExecCredential.
func prepareExecHome(p ExecPrivilege, dataDir string) error {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	home := filepath.Join(abs, execHomeDir)
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(home)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", home)
	}
	if err := os.Lchown(home, int(p.UID), int(p.GID)); err != nil {
		return err
	}
	if err := os.Chmod(home, 0o700); err != nil {
		return err
	}
	return os.Setenv(envExecHome, home)
}

// execScriptDir is the directory under the data directory that custom-tool scripts
// are written to when agent processes run as the executor.
const execScriptDir = "exec-scripts"

// prepareExecScriptDir creates the script directory and returns its path. It is
// owned by root with the executor as its group and mode 0750: the executor can
// reach and read a script there, and cannot create, rename or replace an entry.
// The run directory is no place for the script: the executor can write there, and
// could turn the script's directory into a symlink that root then writes through.
func prepareExecScriptDir(p ExecPrivilege, dataDir string) (string, error) {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(abs, execScriptDir)
	if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	if err := os.Lchown(dir, 0, int(p.GID)); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		return "", err
	}
	return dir, nil
}

// prepareNormaTaskDir creates dir, the directory Norma keeps background-task output
// in: os.TempDir()/norma, a path ARTEX does not choose. Norma creates it with the
// first session and writes <session>/tasks/task_<n>.output below it from the server
// process. The temp directory is world-writable: an executor process that runs
// before that first session could create dir itself and place symlinks in it for
// the server to write through. Created here, before any agent process starts, it is
// root:root 0755. What is found at dir afterwards, created here or already there,
// goes through checkNormaTaskDir, which fails the start for a symlink, for a file
// and for a directory the executor p can write in or replace. Any other directory
// already there is used as found, with a warning when root does not own it or its
// group can write in it: it may belong to another user of this host. A directory
// that was already there is never chmodded, chowned, renamed or removed. Nothing is
// checked or created when the privilege drop is disabled.
func prepareNormaTaskDir(dir string, p ExecPrivilege) error {
	if !p.Enabled {
		return nil
	}
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	// The parent is followed: TMPDIR may be a symlink, and its target holds dir.
	parent, err := os.Stat(filepath.Dir(dir))
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	pst, pok := parent.Sys().(*syscall.Stat_t)
	if !ok || !pok {
		return fmt.Errorf("%s: no owner in its file information", dir)
	}
	warning, err := checkNormaTaskDir(dir, normaTaskDirFacts{
		mode: fi.Mode(), uid: st.Uid, gid: st.Gid,
		parentMode: parent.Mode(), parentUID: pst.Uid, parentGID: pst.Gid,
	}, p.UID, p.GID)
	if err != nil {
		return err
	}
	if warning != "" {
		log.Printf("[exec] %s (uid %d, mode %v) %s", dir, st.Uid, fi.Mode().Perm(), warning)
	}
	return nil
}

// normaTaskDirFacts is what prepareNormaTaskDir reads about <temp>/norma: the Lstat
// of the path (mode carries the file type) and the Stat of its parent directory.
type normaTaskDirFacts struct {
	mode                 fs.FileMode
	uid, gid             uint32
	parentMode           fs.FileMode
	parentUID, parentGID uint32
}

// checkNormaTaskDir decides whether the server may write background-task output
// below dir while agent processes run as execUID and execGID. It decides from the
// owners and the mode bits in f and from the executor identity; an access check
// would answer for root, which the server is. It returns an error when the start
// must fail:
//   - dir is a symlink or not a directory;
//   - the executor uid owns dir: it can change the mode and, even in a sticky
//     parent, rename dir and put another in its place;
//   - the group or other bits let the executor write in dir;
//   - the executor owns the parent directory, or can write in it and it is not
//     sticky: it can rename dir and put another in its place.
//
// Otherwise it returns the reason for a warning, or "" for a directory that root
// owns and only root can write in.
func checkNormaTaskDir(dir string, f normaTaskDirFacts, execUID, execGID uint32) (warning string, err error) {
	refuse := func(why string) error {
		return fmt.Errorf("%s (owner %d:%d, mode %v) cannot hold background-task output while agent processes run as uid %d gid %d: %s; remove the directory or set TMPDIR to a directory the executor cannot write", dir, f.uid, f.gid, f.mode, execUID, execGID, why)
	}
	if f.mode&fs.ModeSymlink != 0 {
		return "", refuse("it is a symbolic link")
	}
	if !f.mode.IsDir() {
		return "", refuse("it is not a directory")
	}
	if why := normaTaskDirExecWrite(f.mode.Perm(), f.uid, f.gid, execUID, execGID); why != "" {
		return "", refuse(why)
	}
	parent := fmt.Sprintf("its parent directory (owner %d:%d, mode %v)", f.parentUID, f.parentGID, f.parentMode)
	if f.parentUID == execUID {
		return "", refuse(parent + " is owned by the executor, which can rename the directory and put another in its place")
	}
	if f.parentMode&fs.ModeSticky == 0 && normaTaskDirExecWrite(f.parentMode.Perm(), f.parentUID, f.parentGID, execUID, execGID) != "" {
		return "", refuse(parent + " is writable by the executor and not sticky: the executor can rename the directory and put another in its place")
	}
	if f.uid != 0 || f.mode.Perm()&0o022 != 0 {
		return "is not a root-owned directory only root can write in: background-task output written there is not protected from its owner", nil
	}
	return "", nil
}

// normaTaskDirExecWrite reports why the executor (execUID, execGID) can write in a
// directory with the permission bits perm, the owner uid and the group gid, or ""
// when it cannot. The owner counts whatever the bits say: it can change them.
func normaTaskDirExecWrite(perm fs.FileMode, uid, gid, execUID, execGID uint32) string {
	switch {
	case uid == execUID:
		return fmt.Sprintf("it is owned by the executor uid %d", execUID)
	case gid == execGID && perm&0o020 != 0:
		return fmt.Sprintf("its group is the executor gid %d and it is group-writable", execGID)
	case perm&0o002 != 0:
		return "it is writable by others"
	}
	return ""
}

// prepareExecScript lets the executor read a script the server wrote: the file stays
// root-owned and becomes readable by the executor group only.
func prepareExecScript(p ExecPrivilege, path string) error {
	if !p.Enabled {
		return nil
	}
	if err := os.Chown(path, -1, int(p.GID)); err != nil {
		return err
	}
	return os.Chmod(path, 0o640)
}

// PrepareExecPrivilege sets up the state the executor needs before the server opens
// its stores. Only the run directories are shared with the executor group (setgid,
// group read/write, umask 002): tasks/<id> (the main agent's directory), the worker
// directories tasks/<id>/i<N> below it, and sessions/<id>. Their parents (tasks/,
// sessions/) are root:root 0755, so the executor cannot create, rename or remove a
// task directory. Inside a run directory new subdirectories inherit the group. The
// entries a task directory holds are shared with the group too. Nothing else under
// the data directory changes; directories a root-only path needs are left as they
// are. It sets p.ScriptDir to the script directory it creates, and creates the
// directory of Norma's background-task output under the temp directory
// (prepareNormaTaskDir); it fails when that directory is already there and the
// executor can write in it or replace it.
func PrepareExecPrivilege(p *ExecPrivilege, dataDir, keyDir, configPath string) error {
	if !p.Enabled {
		return nil
	}
	gid := int(p.GID)
	if err := shareRunDirs(dataDir, gid); err != nil {
		return fmt.Errorf("share the run directories with the executor group: %w", err)
	}
	agent.SetRunDirMaker(func(base, leaf string) error { return makeRunDir(base, leaf, gid) })
	// The file tools open the paths the agent names inside the server: they do it as
	// the executor too (agent/filetools_identity.go).
	if agent.FileToolIdentitySupported() {
		agent.SetFileToolIdentity(&agent.FileToolIdentity{UID: p.UID, GID: p.GID})
	} else {
		log.Printf("[exec] the agent's file tools keep the server's identity on this platform: only their path confinement applies")
	}
	if err := prepareExecHome(*p, dataDir); err != nil {
		return fmt.Errorf("prepare the executor home: %w", err)
	}
	scriptDir, err := prepareExecScriptDir(*p, dataDir)
	if err != nil {
		return fmt.Errorf("prepare the executor script directory: %w", err)
	}
	p.ScriptDir = scriptDir
	if err := prepareNormaTaskDir(filepath.Join(os.TempDir(), "norma"), *p); err != nil {
		return fmt.Errorf("prepare the background-task output directory: %w", err)
	}
	tasks := filepath.Join(dataDir, "tasks")
	for _, name := range []string{"jwt.key", "secret.key"} {
		if keyDir == "" {
			break
		}
		path := filepath.Join(keyDir, name)
		if _, err := os.Stat(path); err == nil {
			if err := ownByRoot(path); err != nil {
				return fmt.Errorf("restrict %s to root: %w", path, err)
			}
			if err := os.Chmod(path, 0o600); err != nil {
				return fmt.Errorf("restrict %s to root: %w", path, err)
			}
		}
	}
	// Files and directories the server creates from now on are group-writable, so
	// the executor can write what the server puts in a run directory.
	syscall.Umask(0o002)
	log.Printf("[exec] agent processes run as uid %d gid %d; the run directories under %s are shared with that group", p.UID, p.GID, tasks)
	return nil
}

// runDirMode is the mode of a run directory: group-writable, and setgid so what is
// created in it keeps the executor group.
const runDirMode = 0o775 | os.ModeSetgid

// setDirOwner makes dir root:gid with mode. dir is opened without following a
// symlink and changed through the descriptor, so a planted link is refused and
// never changes another directory.
func setDirOwner(dir string, gid int, mode os.FileMode) error {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chown(0, gid); err != nil {
		return err
	}
	return f.Chmod(mode)
}

// makeRunDir creates the run directory leaf below base.
func makeRunDir(base, leaf string, gid int) error {
	return makeLeafDir(base, leaf, gid, runDirMode)
}

// makeLeafDir creates the directory leaf below base with mode and the group gid.
// Missing directories between base and the leaf are created root:root 0755; one
// that already exists is left as it is: with the current layout a worker's parent
// (tasks/<id>) is the main agent's own run directory, which is already shared.
func makeLeafDir(base, leaf string, gid int, leafMode os.FileMode) error {
	rel, err := filepath.Rel(base, leaf)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return fmt.Errorf("%s is not below %s", leaf, base)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	dir := base
	for i, part := range parts {
		dir = filepath.Join(dir, part)
		if i < len(parts)-1 {
			if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			continue
		}
		if err := os.Mkdir(dir, leafMode.Perm()); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		return setDirOwner(dir, gid, leafMode)
	}
	return nil
}

// shareRunDirs applies the run-directory layout to what is on disk: tasks/ and
// sessions/ become root:root 0755, and each run directory found below them is
// shared with the executor group with what it holds.
func shareRunDirs(dataDir string, gid int) error {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	for _, sub := range []string{"tasks", "sessions"} {
		root := filepath.Join(dataDir, sub)
		if err := os.Mkdir(root, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := setDirOwner(root, 0, 0o755); err != nil {
			return err
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			dir := filepath.Join(root, e.Name())
			if sub == "tasks" {
				err = shareTaskDir(dir, gid)
			} else {
				err = shareRunDir(dir, gid)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// shareTaskDir shares a task directory, the main agent's run directory, and
// everything it holds with the executor group. The task directory itself stays
// root-owned, so the executor can change what is inside it and cannot rename or
// remove it from tasks/. A symlink among its entries is not followed.
func shareTaskDir(taskDir string, gid int) error {
	return shareRunDir(taskDir, gid)
}

// shareRunDir shares one run directory and what it holds with the executor group.
func shareRunDir(leaf string, gid int) error {
	if err := setDirOwner(leaf, gid, runDirMode); err != nil {
		return err
	}
	return shareWithExecGroup(leaf, gid)
}

// shareWithExecGroup gives the executor group the tree under root: the group owns
// each entry and gets read/write (and traverse on directories), and directories set
// the setgid bit so anything created below them keeps the group. The executor can
// change entries in a run directory concurrently, so each entry is opened relative
// to its already-open parent without following a symlink. Ownership and mode changes
// use the descriptor: replacing a name after the open cannot redirect them to a
// root-only key outside the run directory.
func shareWithExecGroup(root string, gid int) error {
	f, err := os.OpenFile(root, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if errors.Is(err, syscall.ELOOP) {
		// Older task directories can contain symlinks. Like WalkDir, leave the
		// target alone; only the link itself receives the executor group.
		return os.Lchown(root, -1, gid)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return shareOpenedExecEntry(f, gid)
}

func shareOpenedExecEntry(f *os.File, gid int) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink > 1 {
			return fmt.Errorf("refusing to share a file with another hard link")
		}
	}
	if err := f.Chown(-1, gid); err != nil {
		return err
	}
	mode := info.Mode().Perm() | 0o060
	if info.IsDir() {
		mode = (info.Mode().Perm() | 0o070) | os.ModeSetgid
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if !info.IsDir() {
		return nil
	}
	entries, err := f.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name() // one component, relative to the open directory
		fd, err := unix.Openat(int(f.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, syscall.ELOOP) {
			if err := unix.Fchownat(int(f.Fd()), name, -1, gid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		child := os.NewFile(uintptr(fd), name)
		childErr := shareOpenedExecEntry(child, gid)
		closeErr := child.Close()
		if childErr != nil {
			return fmt.Errorf("%s: %w", name, childErr)
		}
		if closeErr != nil {
			return fmt.Errorf("%s: %w", name, closeErr)
		}
	}
	return nil
}

// enterExecutor drops to uid and gid. When this call performs the switch (not in a
// nested shell already running as the executor, whose environment the agent may
// have set), the environment is first rebuilt from the allowlist (agent_env.go)
// and HOME and XDG_CACHE_HOME move to the executor's home. PR_SET_NO_NEW_PRIVS is
// set first, before the identity changes, on the calling thread. The shims call
// this with their thread locked, so the same thread goes on to exec the target and
// the flag is inherited by it and everything it forks. Custom tools take
// SysProcAttr.Credential in the server and do not pass through this shim, so the
// flag is a known gap there.
func enterExecutor(uid, gid int) error {
	if err := setNoNewPrivsFn(); err != nil {
		return fmt.Errorf("no_new_privs must be set before the executor identity is applied: %w", err)
	}
	if os.Getuid() != uid || os.Getgid() != gid {
		if err := sealAgentEnv(); err != nil {
			return err
		}
		for _, kv := range execHomeEnv() {
			k, v, _ := strings.Cut(kv, "=")
			if err := os.Setenv(k, v); err != nil {
				return err
			}
		}
	}
	return dropTo(uid, gid)
}

func execIDsFromEnv() (int, int, error) {
	uid, errU := strconv.Atoi(os.Getenv(envExecUID))
	gid, errG := strconv.Atoi(os.Getenv(envExecGID))
	if errU != nil || errG != nil {
		return 0, 0, errors.New("executor identity missing from the environment")
	}
	return uid, gid, nil
}

// dropTo switches the calling process to uid and gid, for good: the supplementary
// groups, gid and uid all change, and the result is checked. A process already
// running as the executor (a nested bash) passes straight through.
func dropTo(uid, gid int) error {
	if os.Getuid() == uid && os.Getgid() == gid {
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("cannot switch to uid %d: the process is not root", uid)
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid %d: %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	if os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != gid {
		return fmt.Errorf("privilege drop to %d:%d did not take effect", uid, gid)
	}
	return nil
}

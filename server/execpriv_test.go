package server

import (
	"reflect"
	"testing"
)

func TestResolveExecPrivilegeNegativeUIDDisables(t *testing.T) {
	p, err := ResolveExecPrivilege(-1, DefaultExecGID, true)
	if err != nil {
		t.Fatalf("explicit disable must not fail: %v", err)
	}
	if p.Enabled {
		t.Fatal("negative uid must disable the drop")
	}
}

func TestResolveExecPrivilegeRefusesRootIdentity(t *testing.T) {
	for _, c := range [][2]int{{0, DefaultExecGID}, {DefaultExecUID, 0}} {
		if _, err := ResolveExecPrivilege(c[0], c[1], true); err == nil {
			t.Fatalf("uid %d gid %d: root identity must be refused", c[0], c[1])
		}
	}
}

// Without root the drop cannot be applied: an explicit request is a startup error
// (fail closed), the default degrades to a disabled privilege.
func TestResolveExecPrivilegeWithoutRoot(t *testing.T) {
	if serverIsRoot() && execPrivilegeSupported() {
		t.Skip("needs a process that cannot switch identity")
	}
	p, err := ResolveExecPrivilege(DefaultExecUID, DefaultExecGID, false)
	if err != nil || p.Enabled {
		t.Fatalf("default request must degrade quietly: enabled=%v err=%v", p.Enabled, err)
	}
	if _, err := ResolveExecPrivilege(DefaultExecUID, DefaultExecGID, true); err == nil {
		t.Fatal("explicit request must fail closed")
	}
}

func TestResolveExecPrivilegeAsRoot(t *testing.T) {
	if !serverIsRoot() || !execPrivilegeSupported() {
		t.Skip("needs a root process on a platform with credentials")
	}
	p, err := ResolveExecPrivilege(DefaultExecUID, DefaultExecGID, true)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Enabled || p.UID != DefaultExecUID || p.GID != DefaultExecGID {
		t.Fatalf("got %+v", p)
	}
}

func TestExecDropCommandDisabledKeepsCommand(t *testing.T) {
	cmd, args, err := execDropCommand(ExecPrivilege{}, "npx", []string{"-y", "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	if cmd != "npx" || !reflect.DeepEqual(args, []string{"-y", "pkg"}) {
		t.Fatalf("disabled drop must not rewrite the command: %q %v", cmd, args)
	}
}

func TestExecDropCommandWrapsForShim(t *testing.T) {
	p := ExecPrivilege{Enabled: true, UID: 10001, GID: 10002}
	_, args, err := execDropCommand(p, "npx", []string{"-y", "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{execDropArg, "10001", "10002", "--", "npx", "-y", "pkg"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
}

// The MCP command goes through the drop shim when the identity is on, and through
// the environment shim only when it is off.
func TestAgentClientCommandChoosesShim(t *testing.T) {
	cmd, args, err := agentClientCommand(agentEnvPolicy{Enabled: true}, ExecPrivilege{}, "env", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{agentEnvShimArg, "--", "env"}; cmd == "" || !reflect.DeepEqual(args, want) {
		t.Fatalf("environment shim: %q %v, want args %v", cmd, args, want)
	}
	cmd, args, err = agentClientCommand(agentEnvPolicy{Enabled: true}, ExecPrivilege{Enabled: true, UID: 10001, GID: 10002}, "env", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{execDropArg, "10001", "10002", "--", "env"}
	if cmd == "" || !reflect.DeepEqual(args, want) {
		t.Fatalf("drop shim: %q %v, want args %v", cmd, args, want)
	}
}

func TestWithExecPrivilegeSetsServerField(t *testing.T) {
	s := &Server{}
	p := ExecPrivilege{Enabled: true, UID: 10001, GID: 10001}
	WithExecPrivilege(p)(s)
	if s.execPriv != p {
		t.Fatalf("execPriv = %+v, want %+v", s.execPriv, p)
	}
}

// Without the drop PrepareExecPrivilege touches nothing, not even the temp dir.
func TestPrepareExecPrivilegeDisabled(t *testing.T) {
	p := ExecPrivilege{}
	if err := PrepareExecPrivilege(&p, t.TempDir(), "", ""); err != nil {
		t.Fatalf("disabled drop: %v", err)
	}
	if p.ScriptDir != "" {
		t.Fatalf("script dir = %q with the drop disabled", p.ScriptDir)
	}
}

package agent

import (
	"os"
	"runtime"
	"testing"
)

// Without an identity fn runs directly.
func TestRunAsFileToolIdentityWithoutIdentity(t *testing.T) {
	SetFileToolIdentity(nil)
	ran := false
	if err := RunAsFileToolIdentity(func() { ran = true }); err != nil || !ran {
		t.Fatalf("err=%v ran=%v", err, ran)
	}
}

// A process that cannot change its ids (not root, or not Linux) gets an error and fn
// does not run: the file tools fail closed instead of running as the server.
func TestRunAsFileToolIdentityFailsClosed(t *testing.T) {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		t.Skip("root can change its ids")
	}
	SetFileToolIdentity(&FileToolIdentity{UID: 10001, GID: 10001})
	t.Cleanup(func() { SetFileToolIdentity(nil) })
	ran := false
	if err := RunAsFileToolIdentity(func() { ran = true }); err == nil || ran {
		t.Fatalf("err=%v ran=%v, want an error and fn not run", err, ran)
	}
}

// DefaultTools keeps the SDK names (the model sees no change) and replaces only the
// file tools that open a model-supplied path.
func TestDefaultToolsWrapsFileTools(t *testing.T) {
	tools := DefaultTools()
	seen := map[string]bool{}
	for _, tl := range tools {
		seen[tl.Name()] = true
		if tl.Name() != "Read" {
			continue
		}
		if _, ok := tl.(*identityFileTool); !ok {
			t.Fatalf("Read is %T, want the identity wrapper", tl)
		}
	}
	for _, name := range []string{"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "Bash"} {
		if !seen[name] {
			t.Errorf("%s missing from DefaultTools", name)
		}
	}
}

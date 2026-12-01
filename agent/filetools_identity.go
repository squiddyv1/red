package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"
)

// File tool identity. The SDK's file tools (Read, Write, Edit, MultiEdit, LS, Glob,
// Grep) open the paths the model names inside the server process, which is root in
// the Docker image. With the executor privilege drop active (server/execpriv.go) the
// server sets the executor identity here, and each call then reaches the file system
// as that uid and gid, with that gid as its only group: the kernel checks every open,
// create and directory read against the executor's rights, the rights of the agent's
// shell. Linux only; see filetools_identity_linux.go.
//
// The SDK tools are wrapped rather than replaced: their names, descriptions, schemas
// and permission self-checks stay the model's, and only the identity under which
// Call runs changes. Path confinement to the run directory is a separate concern
// (ticket 03's workspace anchoring does not cover the agent's own tools); with the
// executor identity the tools cannot read the keys, the config or the database
// credentials, whatever path they name.

// FileToolIdentity is the uid and gid the file tools access files as.
type FileToolIdentity struct{ UID, GID uint32 }

var fileToolIdentity atomic.Pointer[FileToolIdentity]

// SetFileToolIdentity sets the identity of the file tools; nil restores the
// server's own identity.
func SetFileToolIdentity(id *FileToolIdentity) { fileToolIdentity.Store(id) }

// FileToolIdentitySupported reports whether the file tools can run as another
// identity on this platform.
func FileToolIdentitySupported() bool { return fileIdentitySupported }

// RunAsFileToolIdentity runs fn with the file tool identity, or directly when none
// is set. When it returns an error, fn did not run.
func RunAsFileToolIdentity(fn func()) error {
	id := fileToolIdentity.Load()
	if id == nil {
		fn()
		return nil
	}
	return runWithFileIdentity(*id, fn)
}

// fileToolNames are the SDK default tools that open files by the path the model
// gives them.
var fileToolNames = map[string]bool{
	"Read": true, "Write": true, "Edit": true, "MultiEdit": true,
	"LS": true, "Glob": true, "Grep": true,
}

// DefaultTools is actool.DefaultTools() with the file tools running as the executor
// when the server set an identity, and Bash routed through the per-task sandbox
// runner when ARTEX_SANDBOX=required. Every agent kind builds its base set from it.
func DefaultTools() []actool.CoreTool {
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if fileToolNames[t.Name()] {
			t = &identityFileTool{CoreTool: t}
		} else if t.Name() == "Bash" {
			t = &sandboxBashTool{CoreTool: t}
		}
		out = append(out, t)
	}
	return out
}

// identityFileTool keeps the SDK tool's metadata and permission self-check and
// replaces only Call.
type identityFileTool struct{ actool.CoreTool }

func (t *identityFileTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	idErr := RunAsFileToolIdentity(func() { res, err = t.CoreTool.Call(ctx, in, tc) })
	if idErr != nil {
		return actool.Errorf(fmt.Sprintf("Error: %s cannot run: %v", t.Name(), idErr)), nil
	}
	return res, err
}

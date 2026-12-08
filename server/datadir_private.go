package server

import "os"

// privateDataDirs hold whole conversations (prompts, model output, tool
// results). Norma creates them 0755 and their files 0644, readable by the
// executor.
var privateDataDirs = []string{"transcripts", "noa"}

// disableNormaRipgrepInstall stops Norma's Grep from installing ripgrep: with no
// rg on PATH it runs an unpinned `npm install -g @vscode/ripgrep`, install
// scripts included, unless NORMA_RIPGREP_NO_INSTALL is non-empty. "1" rather
// than "": Norma reads an empty value as unset.
func disableNormaRipgrepInstall() {
	_ = os.Setenv("NORMA_RIPGREP_NO_INSTALL", "1")
}

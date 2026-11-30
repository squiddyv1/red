package db

import (
	"fmt"
	"strings"
)

// terminalIntentStatesSQL is the SQL form of the intent states whose history may
// be inherited by a downstream task. It is the single source of truth for that
// predicate: it must stay identical to inheritedIntentTerminal (the Go-side
// check), which TestTerminalIntentStatesAgree enforces.
const terminalIntentStatesSQL = "'done','blocked','exhausted','stopped'"

// inPlaceholders renders n consecutive positional parameters for a SQL IN (...)
// list, starting at $start: inPlaceholders(2, 3) == "$2,$3,$4". Callers append
// the matching arguments themselves, so argument order stays visible on site.
func inPlaceholders(start, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "$%d", start+i)
	}
	return b.String()
}

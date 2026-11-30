package db

import (
	"fmt"
	"strings"
)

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

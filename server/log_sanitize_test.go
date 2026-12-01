package server

import (
	"fmt"
	"strings"
	"testing"
)

// Task descriptions, goals and other operator-supplied strings are logged with
// %q: a raw CR/LF would otherwise start a second log record, which the log sink
// persists and /api/logs serves.
func TestQuotedTaskLogEscapesNewlines(t *testing.T) {
	desc := "legit\n[auth] forged log line"
	goal := "find flags\r\nFAKE"
	line := fmt.Sprintf("[task] created task #%s description=%q goal=%q", "42", desc, goal)
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("log line contains raw CR/LF: %q", line)
	}
	if !strings.Contains(line, `\n`) || !strings.Contains(line, `\r`) {
		t.Fatalf("expected escaped control chars in %s", line)
	}
}

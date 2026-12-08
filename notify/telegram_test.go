package notify

import (
	"strings"
	"testing"
)

// A newline in an untrusted field (a finding's class, an asset, its title) must
// not forge another line: not a fake "Fake: x" attribute in a single
// notification, and not a fake numbered entry in a digest.
func TestTelegramKeepsUntrustedFieldsOnOneLine(t *testing.T) {
	single := Message{Items: []Item{{
		Severity:  "high",
		Name:      "title",
		VulnClass: "c\nFake: x",
		Assets:    []string{"h\nq"},
	}}}
	text, _ := telegramHTML(single)
	for _, forged := range []string{"\nFake", "\nq"} {
		if strings.Contains(text, forged) {
			t.Errorf("untrusted newline forged a line %q in %q", forged, text)
		}
	}

	digest := batchMsg(1)
	digest.Items[0].Name = "a\n2. Critical · fake entry"
	text, _ = telegramHTML(digest)
	if strings.Contains(text, "\n2. Critical") {
		t.Errorf("untrusted newline forged a digest entry in %q", text)
	}
}

package db

import (
	"strings"
	"testing"
)

// TestProfileColsAlign keeps profileColumnParts, the two generated read lists and
// scanProfile's destinations from drifting apart. A count mismatch is the silent
// failure mode: the Scantargets shift by one and values land in the wrong fields.
func TestProfileColsAlign(t *testing.T) {
	p := &LLMProfile{}
	dest := profileScanDest(&p.APIKey, p)
	if len(dest) != len(profileColumnParts) {
		t.Fatalf("scanProfile destinations=%d, profile columns=%d", len(dest), len(profileColumnParts))
	}

	// The keyed variant is the shared list with exactly its api-key element swapped.
	wantKey := strings.Replace(profileCols, "COALESCE(api_key_hint,'')", "COALESCE(api_key,'')", 1)
	if profileColsKey != wantKey {
		t.Fatalf("profileColsKey drifted from profileCols:\n got %s\nwant %s", profileColsKey, wantKey)
	}

	// The list variant must never expose the stored key, and the keyed one must
	// not silently fall back to the hint.
	if !strings.Contains(profileCols, "COALESCE(api_key_hint,'')") || strings.Contains(profileCols, "COALESCE(api_key,'')") {
		t.Fatal("profileCols must select api_key_hint and not api_key")
	}
	if !strings.Contains(profileColsKey, "COALESCE(api_key,'')") || strings.Contains(profileColsKey, "api_key_hint") {
		t.Fatal("profileColsKey must select api_key and not api_key_hint")
	}

	for i, part := range profileColumnParts {
		if part == "" {
			t.Fatalf("profileColumnParts[%d] is empty", i)
		}
	}
}

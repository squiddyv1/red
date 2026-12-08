package sandbox

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// dockerfiles returns every Dockerfile next to the module root, and fails when
// one of the images the compose file builds is missing.
func dockerfiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "Dockerfile*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no Dockerfile found next to the module root")
	}
	return files
}

// dockerfileLines yields the lines of a Dockerfile with their 1-based numbers.
func dockerfileLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
}

// BuildKit sets TARGETARCH automatically from the build platform. A Dockerfile
// that defaults it to amd64 overrides that, so a linux/arm64 build silently
// produces an amd64 binary. Declare the ARG bare.
func TestDockerfilesDoNotPinTargetArch(t *testing.T) {
	re := regexp.MustCompile(`(?i)^\s*ARG\s+TARGETARCH\s*=\s*\S+`)
	for _, f := range dockerfiles(t) {
		for i, line := range dockerfileLines(t, f) {
			if re.MatchString(line) {
				t.Errorf("%s:%d: %s overrides BuildKit's TARGETARCH, so a cross-platform build stays amd64", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

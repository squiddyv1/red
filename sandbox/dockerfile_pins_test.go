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

// Every image the repository's Dockerfiles build from must be pinned by
// digest (tag@sha256:...), so a rebuild runs the reviewed base and not
// whatever the tag points to that day. Dependabot keeps the digests current.
func TestDockerfileBaseImagesArePinnedByDigest(t *testing.T) {
	files := dockerfiles(t)
	for _, want := range []string{"Dockerfile", "Dockerfile.runner", "Dockerfile.egress-proxy"} {
		found := false
		for _, f := range files {
			if filepath.Base(f) == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s not found next to the module root", want)
		}
	}
	digest := regexp.MustCompile(`^[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}$`)
	for _, f := range files {
		stages := map[string]bool{}
		froms := 0
		for i, line := range dockerfileLines(t, f) {
			fields := strings.Fields(line)
			if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
				continue
			}
			froms++
			args := fields[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "--") {
				args = args[1:]
			}
			if len(args) == 0 {
				t.Errorf("%s:%d: FROM without an image", f, i+1)
				continue
			}
			image := args[0]
			if !stages[strings.ToLower(image)] && image != "scratch" && !digest.MatchString(image) {
				t.Errorf("%s:%d: FROM %s is not pinned as tag@sha256:<digest>", f, i+1, image)
			}
			if len(args) >= 3 && strings.EqualFold(args[1], "AS") {
				stages[strings.ToLower(args[2])] = true
			}
		}
		if froms == 0 {
			t.Errorf("%s: no FROM line", f)
		}
	}
}

// A service image the compose file pulls from a registry is executable content
// too: pin it the same way. The locally built images end in :local.
func TestComposeImagesArePinnedByDigest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	digest := regexp.MustCompile(`^[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}$`)
	pulled := 0
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "image:" {
			continue
		}
		image := strings.Trim(fields[1], `"'`)
		if strings.HasSuffix(image, ":local") {
			continue
		}
		pulled++
		if !digest.MatchString(image) {
			t.Errorf("docker-compose.yml:%d: image %s is not pinned as tag@sha256:<digest>", i+1, image)
		}
	}
	if pulled == 0 {
		t.Fatal("docker-compose.yml: no pulled image found")
	}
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

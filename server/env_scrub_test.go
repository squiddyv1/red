package server

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A child process spawned after startup must not see the startup secrets, while
// other variables still pass through.
func TestScrubSecretEnvHidesSecretsFromChildren(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}
	for _, k := range secretEnv {
		t.Setenv(k, "leak-"+k)
	}
	t.Setenv("ARTEX_SCRUB_KEEP", "kept")

	ScrubSecretEnv()

	out, err := exec.Command(sh, "-c", "env").Output()
	if err != nil {
		t.Fatal(err)
	}
	env := "\n" + string(out)
	for _, k := range secretEnv {
		if strings.Contains(env, "\n"+k+"=") {
			t.Errorf("%s still reaches child processes", k)
		}
	}
	if !strings.Contains(env, "\nARTEX_SCRUB_KEEP=kept\n") {
		t.Errorf("non-secret variable did not reach the child process")
	}
}

// Ambient AWS credentials an operator may have exported for other reasons must
// not reach agent child processes either.
func TestScrubSecretEnvHidesAmbientAWSCredentials(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}
	// The scrub unsets every startup secret; t.Setenv restores each of them for
	// later tests (ARTEX_PG_DSN, ARTEX_SECRET_KEY, the API keys).
	for _, k := range secretEnv {
		t.Setenv(k, os.Getenv(k))
	}
	vars := map[string]string{
		"AWS_ACCESS_KEY_ID":                      "AKIAAMBIENTTEST",
		"AWS_ACCESS_KEY":                         "AKIAALTERNATETEST",
		"AWS_SECRET_ACCESS_KEY":                  "ambient-secret-test",
		"AWS_SECRET_KEY":                         "alternate-secret-test",
		"AWS_SESSION_TOKEN":                      "ambient-session-test",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI":     "http://127.0.0.1:8080/credentials?id=1",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/test",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":      "container-token-test",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/var/run/secrets/token",
		"AWS_WEB_IDENTITY_TOKEN_FILE":            "/var/run/secrets/web-identity",
		"AWS_ROLE_ARN":                           "arn:aws:iam::123456789012:role/test",
	}
	for k, v := range vars {
		t.Setenv(k, v)
	}

	ScrubSecretEnv()

	out, err := exec.Command(sh, "-c", "env").Output()
	if err != nil {
		t.Fatal(err)
	}
	env := "\n" + string(out)
	for k := range vars {
		if strings.Contains(env, "\n"+k+"=") {
			t.Errorf("%s still reaches child processes", k)
		}
	}
}

// New must apply the options it receives. An earlier version accepted
// ...Option and never called them, so the binary kept the secrets in the
// environment while the unit test above still passed.
func TestNewAppliesSecretScrubOption(t *testing.T) {
	// t.Setenv restores both after the test: the scrub unsets them for the rest
	// of this process, and later tests still need the DSN.
	if dsn := os.Getenv("ARTEX_PG_DSN"); dsn != "" {
		t.Setenv("ARTEX_PG_DSN", dsn)
	}
	// The scrub unsets the secrets-at-rest key too: restore it for later tests.
	t.Setenv("ARTEX_SECRET_KEY", os.Getenv("ARTEX_SECRET_KEY"))
	t.Setenv("ANTHROPIC_API_KEY", "scrub-probe")
	t.Setenv("OPENAI_API_KEY", "scrub-probe")

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("no manager: %v", err)
	}
	t.Cleanup(func() { m.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithSecretScrub())

	if os.Getenv("ANTHROPIC_API_KEY") != "" || os.Getenv("OPENAI_API_KEY") != "" {
		t.Fatal("New did not apply WithSecretScrub: the secrets are still in the environment")
	}
}

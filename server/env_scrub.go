package server

import "os"

// secretEnv lists the credentials read from the environment only at startup:
// ARTEX_PG_DSN, ARTEX_PG_PASSWORD and ARTEX_SECRET_KEY by NewManager (the password is
// a separate variable so Docker Compose does not paste it into a connection URL),
// ARTEX_RUNNER_TOKEN by the sandbox client, the API keys by agent.FromEnv inside New.
//
// Ambient AWS credentials are scrubbed too: agent shells, custom tools and MCP
// stdio servers copy os.Environ() when they are spawned, and an operator can
// start the server with AWS_* set for unrelated reasons. Our build has no
// archive store or AWS SDK to capture them first, so dropping them costs
// nothing. Credentials that come from a shared credentials file or the instance
// metadata service are not in the environment and are not covered.
var secretEnv = []string{
	"ARTEX_PG_DSN", "ARTEX_PG_PASSWORD", "ARTEX_SECRET_KEY", "ARTEX_RUNNER_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
	"AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SESSION_TOKEN",
	"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
}

// ScrubSecretEnv removes secretEnv from the process environment once startup has
// read it. Child processes (agent shells, custom tools, MCP stdio servers) copy
// os.Environ() when they are spawned, so they no longer inherit these values.
//
// It runs inside New, after both readers and before the MCP discovery goroutine
// and the task resume loop: both can spawn children, and resuming a task starts
// workers that run shells. Scrubbing in main after New returned left that window
// open.
func ScrubSecretEnv() {
	for _, k := range secretEnv {
		_ = os.Unsetenv(k)
	}
}

// Option configures New. Options keep the test call sites unchanged: only the
// binary opts into scrubbing, because tests create several servers in one
// process and still need ARTEX_PG_DSN on later calls.
type Option func(*Server)

// WithSecretScrub makes New drop the startup secrets after reading them, before
// the MCP discovery goroutine and the task resume loop can spawn children.
func WithSecretScrub() Option { return func(s *Server) { s.scrubSecrets = true } }

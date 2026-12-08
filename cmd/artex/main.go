// Command artex runs the Red backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
  ____  _____ ____
 |  _ \| ____|  _ \
 | |_) |  _| | | | |
 |  _ <| |___| |_| |
 |_| \_\_____|____/
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI autonomous penetration testing system")
	fmt.Printf("  version %s  ·  %s/%s  ·  %s  ·  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main maps run's result onto the process exit code. The body lives in a
// function that can *return* rather than os.Exit, so its own defers still run.
func main() {
	// Started as the Bash PATH shim or as an MCP stdio command wrapper: rebuild the
	// agent environment and exec the real program. It returns only for an ordinary
	// start.
	server.RunAgentEnvShimIfRequested(os.Args)
	// Before any listener or child exists: keep the secrets out of /proc/<pid>/environ.
	server.SealProcessEnv()
	os.Exit(run())
}

// flagWasSet reports whether the operator passed the named flag.
func flagWasSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func run() int {
	var (
		addr    = flag.String("addr", "127.0.0.1:8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		// Identity of every agent process (Bash, the shell, custom tools, MCP stdio).
		// A negative uid turns the drop off; 0 (root) is refused.
		execUID = flag.Int("exec-uid", server.DefaultExecUID, "uid that agent processes run as (Bash, shell, custom tools, MCP stdio); -1 turns the drop off")
		execGID = flag.Int("exec-gid", server.DefaultExecGID, "gid that agent processes run as")
		// Development escape of the isolation self-test, off by default (prefer ARTEX_ALLOW_UNISOLATED=1).
		devNoIsolation = flag.Bool(server.DevNoIsolationFlag, false, "DEVELOPMENT ONLY: start even when the agent isolation self-test fails (legacy alias for ARTEX_ALLOW_UNISOLATED=1); agent processes and file tools may then read the server's keys, config and database credentials")
		// Offline/atomic secret rotation helper invoked by scripts/rotate-secrets.sh.
		rotateSecrets       = flag.Bool("rotate-secrets", false, "re-encrypt database secrets from -rotate-old-secret-file to -rotate-new-secret-file, invalidate active JWT sessions, and exit")
		rotateOldSecretFile = flag.String("rotate-old-secret-file", "", "path to the current secret.key (used with -rotate-secrets)")
		rotateNewSecretFile = flag.String("rotate-new-secret-file", "", "path to the staged new secret.key (used with -rotate-secrets)")
	)
	flag.Parse()

	if *rotateSecrets {
		return runRotateSecrets(*rotateOldSecretFile, *rotateNewSecretFile)
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] config file: %s", cfgPath)
	} else {
		log.Printf("[config] config file: %s (not found — will only try the environment variable ARTEX_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	skillDir, err := config.SkillDir()
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill directory: %s", skillDir)
	// JWT signing key directory (it also holds secret.key, see db.InitSecrets).
	keyDir := config.KeyDir()
	log.Printf("[config] JWT key directory: %s", keyDir)
	// The key files and the config file (which can carry the database DSN) are
	// owner-only before anything reads or spawns: an agent process must not be able
	// to read them, or plant one for the next start (secret_perms.go).
	if err := server.PrepareSecretPermissions(keyDir, cfgPath); err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	// Agent processes run as the executor identity, never as the server's root (see
	// server/execpriv.go). An explicit option that cannot be applied stops the start.
	priv, err := server.ResolveExecPrivilege(*execUID, *execGID, flagWasSet("exec-uid") || flagWasSet("exec-gid"))
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if err := server.PrepareExecPrivilege(&priv, *dataDir, keyDir, cfgPath); err != nil {
		log.Printf("[config] prepare agent isolation failed: %v", err)
		return 1
	}
	// Agent processes get a fixed allowlisted environment (agent_env.go) and, when
	// the drop is on, the executor identity. The PATH shim must be in place before
	// anything can start a shell or a stdio MCP server.
	if err := server.InstallAgentEnvShim(priv); err != nil {
		log.Printf("[exec] %v", err)
		return 1
	}
	// Tighten an existing key directory before running the isolation self-test: a
	// host bind mount (typically 0755) masks the image's 0700.
	// The MITM CA key is tightened too, before traffic.Open exists to do it: a key
	// an older version left world-readable (0644) would otherwise fail the
	// self-test on upgrade. So are the transcripts and noa archives (whole
	// conversations): Norma leaves them 0755/0644, readable by the executor.
	keyLockErr := errors.Join(server.LockDownKeyDir(keyDir), server.LockDownCAKey(*dataDir), server.LockDownPrivateDataDirs(*dataDir))
	// Before the listener opens and any agent runs: check that the isolation above
	// holds (server/isolation.go). Where the host can isolate agents the start is
	// fail-closed unless ARTEX_ALLOW_UNISOLATED=1; elsewhere it degrades and says so.
	dsn, _, dsnErr := config.PostgresDSN()
	if dsnErr != nil {
		dsn = ""
	}
	selfTest := server.IsolationSelfTest(priv, server.IsolationTargets{
		DataDir: *dataDir, KeyDir: keyDir, ConfigPath: cfgPath, SkillDir: skillDir, DSN: dsn,
	})
	if keyLockErr != nil {
		selfTest = errors.Join(keyLockErr, selfTest)
	}
	allowUnisolated := server.AllowUnisolatedFromEnv() || *devNoIsolation
	isolation, err := server.EnforceIsolation(runtime.GOOS, priv, selfTest, allowUnisolated)
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	// Proxies whose X-Forwarded-For the login rate limit reads; empty trusts none.
	trusted, err := server.ParseTrustedProxies(os.Getenv("ARTEX_TRUSTED_PROXIES"))
	if err != nil {
		log.Printf("[config] ARTEX_TRUSTED_PROXIES: %v", err)
		return 1
	}
	if len(trusted) > 0 {
		log.Printf("[config] trusted proxies: %v", trusted)
	}
	// Execution sandbox: agent commands, custom tools and stdio MCP servers never
	// run in the panel container in required mode. The runner is unreachable only
	// by a deliberate operator choice (off) or a broken deployment: the panel then
	// refuses to start tasks, with no local fallback.
	sandboxCfg, err := sandbox.PanelConfigFromEnv()
	if err != nil {
		log.Printf("[sandbox] invalid configuration: %v", err)
		return 1
	}
	var sandboxClient server.SandboxClient
	if sandboxCfg.Mode == sandbox.ModeRequired {
		sandboxClient = sandbox.NewClient(sandboxCfg.RunnerURL, sandboxCfg.RunnerToken)
		hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
		h, herr := sandboxClient.Health(hctx)
		hcancel()
		if herr != nil || !h.OK || !h.Docker {
			log.Printf("[sandbox] ARTEX_SANDBOX=required: runner is currently unavailable; tasks will be refused until artex-runner is healthy (runner_url=%s err=%v)", sandboxCfg.RunnerURL, herr)
		} else {
			log.Printf("[sandbox] ARTEX_SANDBOX=required: connected to artex-runner (runner_url=%s workers=%d version=%s)", sandboxCfg.RunnerURL, h.Workers, h.Version)
		}
	} else {
		server.LogSandboxOffBanner()
	}
	srv := server.New(ctx, mgr, skillDir, *dataDir, keyDir, server.WithSecretScrub(), server.WithAgentEnv(), server.WithExecPrivilege(priv), server.WithIsolationStatus(isolation), server.WithTrustedProxies(trusted), server.WithSandbox(sandboxClient, sandboxCfg.Mode))
	// ReadTimeout bounds how long the request headers and body may take to
	// arrive. It does not limit how long a handler runs, so the event streams
	// stay open. WriteTimeout is left unset: a write deadline would cut them.
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	go func() {
		log.Printf("Red %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Wait for a stop signal.
	<-ctx.Done()

	// Restore default signal handling: srv.Shutdown below waits for agent runs to
	// stop, and a second Ctrl-C or SIGTERM must still be able to kill the process.
	stop()
	log.Println("shutting down... (signal again to force exit)")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	// Stop and drain every agent/background goroutine before the deferred manager
	// close releases the database pool and the data directory. Shutdown also
	// flushes the circuit-breaker state (the health writer exits on ctx cancel).
	srv.Shutdown()
	return 0
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}

// runRotateSecrets re-encrypts every sealed database value from the old key to
// the new one and bumps auth.password_version so existing sessions are refused
// once the server restarts. It is driven by scripts/rotate-secrets.sh, which
// moves the new key file into place only after this returns 0: a failure here
// therefore leaves both the data and the key file as they were.
func runRotateSecrets(oldPath, newPath string) int {
	if strings.TrimSpace(oldPath) == "" || strings.TrimSpace(newPath) == "" {
		log.Printf("[rotate-secrets] both -rotate-old-secret-file and -rotate-new-secret-file are required")
		return 2
	}
	oldRaw, err := os.ReadFile(oldPath)
	if err != nil {
		log.Printf("[rotate-secrets] read old secret key failed: %v", err)
		return 1
	}
	newRaw, err := os.ReadFile(newPath)
	if err != nil {
		log.Printf("[rotate-secrets] read new secret key failed: %v", err)
		return 1
	}
	oldKey, err := db.ParseSecretKey(string(oldRaw))
	if err != nil {
		log.Printf("[rotate-secrets] invalid old secret key: %v", err)
		return 1
	}
	newKey, err := db.ParseSecretKey(string(newRaw))
	if err != nil {
		log.Printf("[rotate-secrets] invalid new secret key: %v", err)
		return 1
	}
	dsn, _, err := config.PostgresDSN()
	if err != nil {
		log.Printf("[rotate-secrets] database DSN unavailable: %v", err)
		return 1
	}
	pg, err := db.Open(dsn)
	if err != nil {
		log.Printf("[rotate-secrets] open database failed: %v", err)
		return 1
	}
	defer pg.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rotated, pwdVer, err := pg.RotateSecretKey(ctx, oldKey, newKey, true)
	if err != nil {
		log.Printf("[rotate-secrets] database secret rotation failed: %v", err)
		return 1
	}
	log.Printf("[rotate-secrets] completed: %d value(s) re-encrypted; auth.password_version=%d", rotated, pwdVer)
	return 0
}

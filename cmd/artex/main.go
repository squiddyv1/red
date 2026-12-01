// Command artex runs the Red backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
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

func run() int {
	var (
		addr    = flag.String("addr", "127.0.0.1:8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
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
	// Agent processes get a fixed allowlisted environment (agent_env.go). The PATH
	// shim must be in place before anything can start a shell or a stdio MCP server.
	if err := server.InstallAgentEnvShim(); err != nil {
		log.Printf("[exec] %v", err)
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
	srv := server.New(ctx, mgr, skillDir, *dataDir, keyDir, server.WithSecretScrub(), server.WithAgentEnv(), server.WithTrustedProxies(trusted))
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

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	// The health writer flushes on ctx cancellation. Wait for it before the
	// deferred manager close, so the last cooling-off window is not written at a
	// closed database.
	srv.FlushLLMHealth()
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

#!/usr/bin/env bash
# ARTEX update script: (1) Docker update (rebuild the image from this checkout)  (2) local build update (rebuild the binary)
# Counterpart of install.sh: install handles the first-time setup, update upgrades to a new version.
# No manual DB migration needed — artex idempotently re-runs schema.sql on every start (with ADD COLUMN/CREATE
# INDEX IF NOT EXISTS), so "restart equals migrate". Data (pgdata volume, ./data, ./skills) is not affected.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# ── Optional: sync the repo to the latest code (compose/scripts/local build sources all update through it) ───────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "not a git working copy, skipping git pull"; return; }
  [ "$(ask 'Pull the latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    # Continuing would rebuild the OLD tree and still print "Build complete":
    # exactly the silent stale upgrade this script exists to prevent.
    cat >&2 <<'RECOVER'
[!] git pull could not fast-forward. This happens when the checkout has local
    changes, or when it was cloned before the history rewrite of 2026-10-23.
    Refusing to rebuild stale code. Recover, then rerun this script:
      keep your changes:  git stash && git fetch origin && git reset --hard origin/main && git stash pop
      discard them:       git fetch origin && git reset --hard origin/main
RECOVER
    die "aborting: nothing was rebuilt"
  fi
}

# ensure_docker_engine refuses a container engine the sandbox cannot use, before
# the images are rebuilt. Rootless Podman answers the Docker CLI through its
# compat socket, but artex-runner mounts /var/run/docker.sock inside its
# container, so the update would end with an unhealthy runner after a full build.
ensure_docker_engine(){
  local info
  if ! info="$(docker info 2>&1)"; then
    warn "the Docker engine is not reachable:"
    printf '%s\n' "$info" | sed 's/^/      /' >&2
    die "start Docker (or add your user to the docker group and log in again), then rerun this script"
  fi
  case "${DOCKER_HOST:-}" in
    *podman*)
      die "rootless Podman is not supported by the sandbox: artex-runner mounts /var/run/docker.sock, while Podman exposes its socket under XDG_RUNTIME_DIR. Use Docker Engine (docker-ce or Docker Desktop)" ;;
  esac
  if docker version 2>/dev/null | grep -qi podman; then
    die "rootless Podman is not supported by the sandbox: artex-runner mounts /var/run/docker.sock, while Podman exposes its socket under XDG_RUNTIME_DIR. Use Docker Engine (docker-ce or Docker Desktop)"
  fi
  if [ -n "${DOCKER_HOST:-}" ] && [ ! -S /var/run/docker.sock ]; then
    die "the sandbox runner needs /var/run/docker.sock but it is missing, and DOCKER_HOST is set to ${DOCKER_HOST}. Run Docker with its default socket, or make it available at /var/run/docker.sock"
  fi
}

# ensure_runner_token fills ARTEX_RUNNER_TOKEN in .env once. An existing .env
# from before the sandbox gets one before the upgrade; compose refuses to start
# without it.
ensure_runner_token(){
  [ -f .env ] || return 0
  grep -q '^ARTEX_RUNNER_TOKEN=.' .env && return 0
  if grep -q '^ARTEX_RUNNER_TOKEN=' .env; then
    sed -i.bak "s|^ARTEX_RUNNER_TOKEN=.*|ARTEX_RUNNER_TOKEN=$(rand)|" .env
    rm -f .env.bak
  else
    printf '\nARTEX_RUNNER_TOKEN=%s\n' "$(rand)" >> .env
  fi
  ok "ARTEX_RUNNER_TOKEN generated"
}

# ── (1) Docker update ───────────────────────────────
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not detected; install and deploy with ./install.sh first"
  [ -f .env ] || die ".env not found; run ./install.sh first to complete the initial deployment"
  ensure_docker_engine
  ensure_runner_token

  # Touch only artex and artex-runner: postgres is pinned to 16-alpine and does not
  # need upgrading along (pulling it wastes bandwidth, and a major version bump risks
  # compatibility). The worker and proxy images are built locally because the runner
  # creates one container of each per task.
  info "Building the panel and the sandbox images from this checkout…"
  docker compose build artex artex-runner
  docker compose --profile build-only build artex-worker artex-egress-proxy
  info "Recreating artex and artex-runner (schema migrates automatically on restart)…"
  docker compose up -d artex artex-runner
  ok "Update complete → http://localhost:8787"
  info "Agent isolation is on by default: agent shells, custom tools and stdio MCP"
  info "servers run in a disposable per-task worker container (ARTEX_SANDBOX=required)."
  info "The panel tightens keys/ to 0700 itself; data/ and skills/ must be traversable"
  info "by uid 10001 and not writable by it (root-owned 0755 is correct)."
  info "View logs: docker compose logs -f artex"
  info "Clean up old images (optional): docker image prune -f"
}

# ── (2) Local build update ──────────────────────────────
update_local(){
  command -v go >/dev/null 2>&1 || die "Go (>=1.26) not detected: https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found — use ./install.sh instead for a first-time deployment"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding frontend static assets…"
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Recompiling the embedded single binary…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn "npm not detected: building a backend **without the embedded frontend** (run the frontend separately with npm run dev)"
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok "Build complete → ./artex"
  warn "Restart the running artex process to take effect (schema migrates automatically on restart)"
}

echo "=============================="
echo "  ARTEX Update"
echo "  1) Docker update (pull new image and rebuild)"
echo "  2) Local update (rebuild with go)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "invalid choice" ;;
esac

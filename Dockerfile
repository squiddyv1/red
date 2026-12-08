# syntax=docker/dockerfile:1
#
# Multi-stage build: `docker compose up -d --build` (or `docker build .`) produces
# the complete image from source. No prebuilt binary in the build context is needed,
# so a fresh `git clone` builds — dist/ is git-ignored and is no longer required.
#
#   frontend (web) -> Go binary with embedded UI (build) -----> panel (last, default)
#                                                        \___> worker (sandbox)
#   tools (python + the agent recon toolset) is shared by both runtime targets.
#
# The Go binary is produced by build.sh with the same flags the release workflow's
# binaries job uses, so the image binary and the published release binary come from
# one source.

# ---------------------------------------------------------------- frontend ---
# Pinned to the Node 22 line the CI/release workflows use. On the build platform
# only; the frontend static export is architecture-independent.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build:static

# ------------------------------------------------------------- Go binary ---
# Pinned to the Go 1.26 line (matches go.mod and the release binaries job). The
# binary is CGO-free, so this stage runs on the build platform and cross-compiles
# to $TARGETARCH without QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Reuse the frontend built above; build.sh skips its own frontend step.
COPY --from=web /src/web/out ./server/webui/dist
ARG ARTEX_VERSION=dev
ARG TARGETOS
ARG TARGETARCH
# Same flags as the release binaries job (ARTEX_COMPRESS=0, -trimpath,
# -X main.version), driven through build.sh so there is one build path.
RUN ARTEX_SKIP_FRONTEND=1 \
    ARTEX_SKIP_NPM_CI=1 \
    ARTEX_COMPRESS=0 \
    ARTEX_OUTPUT=/out/artex \
    ARTEX_BUILD_VERSION="${ARTEX_VERSION}" \
    bash ./build.sh --target "${TARGETOS:-linux}/${TARGETARCH:-amd64}"

# ------------------------------------------------------------ exec wrapper ---
# artex-exec-wrap is PID 1 of the sandbox worker (reaps orphans) and runs each
# exec in its own process group with a hard timeout; it also provides the
# /proc-based kill of every executor process.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS wrap-build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/artex-exec-wrap/ ./cmd/artex-exec-wrap/
COPY cmd/artex-nmap/ ./cmd/artex-nmap/
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" \
    -o /out/artex-exec-wrap ./cmd/artex-exec-wrap \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" \
    -o /out/artex-nmap ./cmd/artex-nmap

# ------------------------------------------------------- agent toolset ---
# Everything an agent process may run, shared by the panel and the sandbox
# worker so the worker is not a slimmer, second-class image. It deliberately
# contains no ARTEX binary or application files: the two runtime targets below
# add those.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS tools
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples (add/remove as needed).
# Node 22.x comes from NodeSource: bookworm's apt nodejs is 18, Playwright requires >=20,
# and 20 is end-of-life. 22 matches the CI and release workflows.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries installed
# into /usr/local/bin so hunt workers can run them directly through their Bash tool.
# Versions pinned per tool; upgrade deliberately. sqlmap is a python checkout (no
# release binaries) symlinked into PATH.
ARG NUCLEI_VERSION=v3.11.1
ARG HTTPX_VERSION=v1.12.0
ARG SUBFINDER_VERSION=v2.17.0
ARG KATANA_VERSION=v1.8.0
ARG FFUF_VERSION=v2.3.0
ARG DALFOX_VERSION=v3.2.4
RUN set -eux; \
    base="https://github.com"; \
    pd_fetch() { repo="$1"; ver="$2"; name="$3"; nov="${ver#v}"; \
      curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 "$base/$repo/releases/download/$ver/${name}_${nov}_linux_${TARGETARCH}.zip" -o /tmp/t.zip \
      && unzip -o -q /tmp/t.zip -d /tmp/td \
      && find /tmp/td -type f -name "$name" -exec install -m 0755 {} /usr/local/bin/ \; \
      && rm -rf /tmp/t.zip /tmp/td; }; \
    case "$TARGETARCH" in amd64) FFUF_ARCH=amd64; DALFOX_ARCH=x86_64;; arm64) FFUF_ARCH=arm64; DALFOX_ARCH=aarch64;; esac; \
    pd_fetch projectdiscovery/nuclei "$NUCLEI_VERSION" nuclei; \
    pd_fetch projectdiscovery/httpx "$HTTPX_VERSION" httpx; \
    pd_fetch projectdiscovery/subfinder "$SUBFINDER_VERSION" subfinder; \
    pd_fetch projectdiscovery/katana "$KATANA_VERSION" katana; \
    tar_fetch() { url="$1"; name="$2"; \
      curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 "$url" -o /tmp/t.tgz \
      && mkdir -p /tmp/td && tar -xzf /tmp/t.tgz -C /tmp/td \
      && find /tmp/td -type f -name "$name" -exec install -m 0755 {} /usr/local/bin/ \; \
      && rm -rf /tmp/t.tgz /tmp/td; }; \
    tar_fetch "$base/ffuf/ffuf/releases/download/$FFUF_VERSION/ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz" ffuf; \
    tar_fetch "$base/hahwul/dalfox/releases/download/$DALFOX_VERSION/dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" dalfox; \
    git clone --depth 1 https://github.com/sqlmapproject/sqlmap /opt/sqlmap; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    nuclei -version >/dev/null; httpx -version; subfinder -version; katana -version; \
    ffuf -V >/dev/null; dalfox --version >/dev/null 2>&1 || true; sqlmap --version >/dev/null

# Preinstall Playwright MCP and CLI (globally) so no network download is needed at runtime.
# @playwright/mcp: the seeded browser MCP runs the playwright-mcp binary directly.
# `npx @playwright/mcp` is not used: it queries the npm registry on every start even
# with the package installed globally, which failed offline and ignored the pin.
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# Then install playwright (browser management) and preinstall chromium plus its system
# dependencies via --with-deps, so MCP/CLI work on first start inside the container
# without downloading browsers over the network.
# @playwright/mcp and @playwright/cli bundle their own playwright-core, which can expect a
# different Chromium build than playwright itself installs, so run the playwright-core
# binary npm links for @playwright/mcp to install that build too; without it neither can
# launch a browser. (playwright-core's exports map hides cli.js from require.resolve.)
# This must run BEFORE bbot: bbot's gowitness setup downloads an x86_64 Chrome that cannot
# run in this arm64 image, then falls back to `which chromium`; the symlink below gives it
# the bundled arm64 Chromium so its dry-run passes.
# All three packages are pinned; upgrade deliberately. Each pin must bundle Chromium
# 157.0.8103.50 or later (CVE-2026-125350; the pins below all bundle 159.0.8154.6,
# Playwright revision 1255), and server/playwright_pins_test.go refuses older ones.
ARG PLAYWRIGHT_MCP_VERSION=0.0.86
ARG PLAYWRIGHT_CLI_VERSION=0.1.25
ARG PLAYWRIGHT_VERSION=1.65.1
RUN npm install -g "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && "$(npm root -g)/@playwright/mcp/node_modules/.bin/playwright-core" install chromium \
    && ln -sf /root/.cache/ms-playwright/chromium-*/chrome-linux*/chrome /usr/local/bin/chromium \
    && rm -rf /var/lib/apt/lists/*
# Agent processes run as the executor with HOME and XDG_CACHE_HOME in the data
# directory (server/execpriv_unix.go); the browsers installed above stay in root's
# cache, which /root's 0711 lets the executor reach.
ENV PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright

# bbot recursive recon orchestrator (#117): blacklanternsecurity/bbot, AGPL-3.0
# (same license as ARTEX; standalone CLI dependency, not linked code). Pinned
# version, own venv to isolate from the image python. Module dependencies are
# preinstalled (--install-all-deps) so scans never need pip at runtime, which
# would fail under a program's egress allowlist.
ARG BBOT_VERSION=3.0.2
RUN set -eux; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir "bbot==${BBOT_VERSION}"; \
    ln -s /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    bbot -y --install-all-deps; \
    bbot --version >/dev/null; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness >/dev/null 2>&1 || true; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness --no-color >/tmp/bbot-dry.log 2>&1 || true; \
    ! grep -qE "Installing|ERRR|CRITICAL" /tmp/bbot-dry.log || { cat /tmp/bbot-dry.log; exit 1; }

# ------------------------------------------------------ nuclei templates ---
# nuclei ships no templates in the binary: without a set it tries to clone
# projectdiscovery/nuclei-templates into $HOME on first run. In the sandbox the
# only route out is the per-task egress proxy (approved scope only), so that
# clone fails softly and a scan runs with an empty template set. Bake a pinned
# set at a fixed path instead and point nuclei at it, so neither the worker nor
# the panel depends on HOME or on runtime network access. The directory stays
# root-owned and world-readable; scans never need to write to it.
ARG NUCLEI_TEMPLATES_VERSION=v10.5.1
ARG NUCLEI_TEMPLATES_COMMIT=79fb682760ab3d5b0e22afbb44709353cbebf023
RUN set -eux; \
    git clone --quiet --depth 1 --branch "$NUCLEI_TEMPLATES_VERSION" \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates; \
    commit="$(git -C /opt/nuclei-templates rev-parse HEAD)"; \
    if [ "$commit" != "$NUCLEI_TEMPLATES_COMMIT" ]; then \
      echo "nuclei-templates commit mismatch: want $NUCLEI_TEMPLATES_COMMIT got $commit" >&2; exit 1; \
    fi; \
    rm -rf /opt/nuclei-templates/.git; \
    count="$(find /opt/nuclei-templates -name '*.yaml' | wc -l)"; \
    echo "baked nuclei templates: $count"; \
    test "$count" -gt 10000
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true
# Keep this a check, not an update: -duc stops the routine update check first.
RUN set -eux; \
    templates="$(nuclei -tl -silent -duc | wc -l)"; \
    echo "nuclei templates visible at build time: $templates"; \
    test "$templates" -gt 10000

# No setuid or setgid programs (su, passwd, mount, bbot's chrome_sandbox, ...):
# the panel's executor and the sandbox worker both run as an unprivileged uid
# and must not regain root through one, even without no-new-privileges.
# /root's 0711 is what lets uid 10001 traverse to the Playwright browsers under
# /root/.cache/ms-playwright (PLAYWRIGHT_BROWSERS_PATH).
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + && chmod 0711 /root

# ---------------------------------------------------------------- worker ---
# The disposable per-task container the agent runs in (CONTRACT.md §4): uid/gid
# 10001, read-only rootfs, cap-drop ALL, no-new-privileges, a pids/memory/cpu
# limit, tmpfs /tmp and /home/exec, and exactly one bind mount: the task
# workspace at /workspace. It joins only its task's internal network, so its
# only route out is the per-task egress proxy. Compose builds this target as
# artex-worker:local; `docker build .` still produces the panel (last stage).
FROM tools AS worker
COPY --from=wrap-build /out/artex-exec-wrap /usr/local/bin/artex-exec-wrap
# nmap on the worker PATH is the task-proxy TCP connect scan (cmd/artex-nmap):
# /usr/local/bin comes before /usr/bin, and the stock /usr/bin/nmap has no
# default route, so it reports every approved port filtered (net-unreach).
COPY --from=wrap-build /out/artex-nmap /usr/local/bin/nmap
RUN set -eux; \
    chmod 0755 /usr/local/bin/artex-exec-wrap /usr/local/bin/nmap; \
    groupadd -g 10001 exec; \
    useradd -u 10001 -g 10001 -d /home/exec -m -s /bin/bash exec; \
    mkdir -p /workspace /home/exec; \
    chown -R 10001:10001 /workspace /home/exec

# Prebuild the system modules into the worker's pycache prefix so imports do not
# recompile the stdlib on every run; Python never reads a workspace __pycache__.
RUN python3 -X pycache_prefix=/usr/local/lib/artex-pycache -m compileall -q -j0 \
      "$(python3 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" /usr/local/lib/python3.12/site-packages

USER 10001:10001
WORKDIR /workspace
ENV HOME=/home/exec \
    LANG=C.UTF-8 \
    TERM=xterm
CMD ["sleep", "infinity"]

# ----------------------------------------------------------------- panel ---
# Last stage: `docker build .` and `docker compose build artex` both default to
# it. It adds the ARTEX binary, its entrypoint and the executor's passwd entry
# on top of the shared toolset.
FROM tools AS panel
WORKDIR /app
# A passwd and group entry for the agent executor (the default -exec-uid and
# -exec-gid, 10001). Agent processes and stdio MCP servers run as that uid, and
# programs that look their own user up refuse to start without an entry: ssh
# exits with "No user exists for uid 10001". The home is the executor home the
# server prepares under the data directory. A custom -exec-uid needs its own entry.
RUN groupadd --gid 10001 artex-exec \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app/data/exec-home \
       --shell /usr/sbin/nologin artex-exec
# Binary compiled from source in the build stage above.
COPY --from=build /out/artex /app/artex
# Daemon startup script: relaunches the process after a crash and forwards SIGTERM
# to artex — docker stop only signals PID 1; without forwarding, artex never receives it,
# cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
# Secrets-at-rest key rotation (README: "Rotating the keys").
COPY scripts/rotate-secrets.sh /app/scripts/rotate-secrets.sh
RUN chmod +x /app/artex /app/start.sh /app/scripts/rotate-secrets.sh && mkdir -p -m 0700 /app/keys
COPY skills/ /app/skills/
# persistence points: data/ (SQLite, task files) and keys/ (jwt.key, via ARTEX_JWT_KEY_DIR)
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]

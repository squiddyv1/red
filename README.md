<p align="center"><img src="screenshots/banner.png" alt="Red: LLM-driven autonomous penetration testing" width="100%"></p>

# Red

Red is an independently maintained fork of an open-source, LLM-driven penetration testing system. It combines a Go backend, a Next.js console, PostgreSQL, and task-scoped agents that use real security tools under operator control.

This fork keeps the upstream planner, worker, and dual-graph architecture. It adds an English interface, revised Red UI, possible-duplicate finding review, expanded offensive-security skills, and continued fixes across the console and agent workflow.

Some internal imports, runtime settings, database identifiers, and service names retain their upstream values for compatibility. Those identifiers are implementation details; the product and repository name is Red.

## What Red does

- Runs task-scoped assessments with a planner, concurrent workers, and human-in-the-loop chat.
- Maintains a shared asset graph and a separate exploration graph for each task.
- Records tool activity, proxy traffic, evidence, findings, and agent sessions.
- Flags possible duplicate findings for review without discarding the original evidence.
- Supports manual vulnerability retesting while preserving the original task and its history.
- Imports assets from ScopeSentry and captures authenticated browser traffic through the bundled extension.
- Connects to MCP servers, loads local skills, sends notifications, and generates reports.

Use Red only against systems you own or have explicit permission to test.

## Screenshots

Captured from a fresh installation with an empty database.

| Dashboard | Tasks |
| :---: | :---: |
| ![Dashboard](screenshots/dashboard.png) | ![Tasks](screenshots/tasks.png) |
| **Findings** | **Traffic** |
| ![Findings](screenshots/findings.png) | ![Traffic](screenshots/traffic.png) |
| **Assets** | **Operator chat** |
| ![Assets](screenshots/assets.png) | ![Chat](screenshots/chat.png) |
| **Agents** | **LLM configuration** |
| ![Agents](screenshots/agents.png) | ![LLM configuration](screenshots/llm.png) |
| **Interception rules** | **System logs** |
| ![Interception rules](screenshots/intercept.png) | ![System logs](screenshots/logs.png) |

## Architecture

| Layer | Responsibility |
| --- | --- |
| Web console | Next.js static export for tasks, assets, findings, traffic, graphs, agents, and settings. Release builds embed it in the Go binary. |
| Backend | Go `net/http` server providing the REST API, JWT authentication, server-sent events, task lifecycle, and traffic ingestion. |
| Agents | A planner dispatches intents, workers execute them with tools, and interactive and retesting agents handle operator-driven work. |
| Storage | PostgreSQL stores assets, exploration state, findings, sessions, configuration, and activity. The schema is applied automatically at startup. |
| Execution | Local tools, MCP servers, skills, a recording proxy, and an approval gate support controlled testing. |

The asset graph records what has been discovered. The exploration graph records why each test ran, which facts it produced, and how those facts led to later steps. Anchors connect the two graphs so the console can show coverage for each asset.

## Requirements

For the Docker installation:

- Docker Engine with the Compose plugin and the buildx plugin. Rootless Podman is not supported: the sandbox runner mounts `/var/run/docker.sock`.
- An Anthropic or OpenAI API key for agent execution, or a compatible provider such as Ollama

For a local source build:

- Go 1.26.10 or newer
- Node.js 22 and npm
- PostgreSQL
- An LLM provider for agent execution

The application can start without an LLM key. Add the key later in **System Settings > LLM Configuration** before starting agent work.

## Installation

### Guided installation

```bash
git clone https://github.com/squiddyv1/red.git
cd red
./install.sh
```

The installer offers two paths:

1. Docker: creates `.env`, builds the image locally, and starts the application with PostgreSQL.
2. Local: asks for PostgreSQL connection details, creates `config.json`, builds the console and backend, and starts the application.

Open http://localhost:8787 and complete the first-run setup. The setup page asks for the one-time token printed during startup. For a Docker installation, find it with:

```bash
docker compose logs | grep "Setup token"
```

### Docker Compose

```bash
git clone https://github.com/squiddyv1/red.git
cd red
cp .env.example .env
```

Edit `.env`, replace the PostgreSQL password, and set `ARTEX_RUNNER_TOKEN` to a
random value (for example `openssl rand -hex 24`). Add an LLM key now or
configure it later in the console, then run:

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

The images are built from the local checkout. Application data, skills, keys, and the PostgreSQL volume persist across container rebuilds.

Agent commands run in disposable per-task worker containers created by
`artex-runner`. The worker image is built from the same `tools` stage as the
panel, so it has the same recon toolset. The sandbox is required by default: if
the runner is unhealthy, the console refuses to start a task and pauses a
running one rather than falling back to executing in the panel. The runner is
the only service with the
Docker socket; the panel reaches it over an internal network. See
[docs/SANDBOX.md](docs/SANDBOX.md) for the components, the egress allowlist and
the explicit degraded mode (`ARTEX_SANDBOX=off`).

`POSTGRES_PASSWORD` is passed to the server as its own variable and percent-encoded into the connection URL, so a password may contain `/`, `?`, `%`, `@`, `:` or spaces. In `.env`, quote a value that contains `#`, and write `$$` for a literal `$`. An explicit `ARTEX_PG_DSN` still overrides the assembled URL.

The web console listens on `127.0.0.1:8787` by default. Use an SSH tunnel or a correctly configured reverse proxy for remote access. The Docker publish address and trusted-proxy settings are documented in `.env.example`.

### Build from source

Create `config.json` from the supplied example and edit its database section:

```bash
cp config.example.json config.json
```

Build the frontend and embed it in the backend:

```bash
cd web
npm ci
npm run build:static
cd ..
mkdir -p server/webui
rm -rf server/webui/dist
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -trimpath ./cmd/...
./start.sh
```

The startup script supervises the process and restarts it after an abnormal exit. Pass backend flags through the script, for example:

```bash
./start.sh -addr :8787 -proxy :8788
```

To produce cross-platform release archives instead:

```bash
./build.sh --release
```

Archives are written under `dist/`. UPX compression is optional and disabled by default because some environments reject self-extracting binaries.

## Configuration

### Database

Local installations read PostgreSQL settings from `config.json`. Docker installations read them from `.env`. `config.example.json` also documents the connection-string override and skill-directory setting.

Keep `config.json`, `.env`, signing keys, and runtime data out of version control. They can contain credentials and assessment data.

### LLM providers

Set `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` before startup, or configure a provider in the console. Supported provider modes include Anthropic, OpenAI, OpenAI Responses, and Ollama. Agent profiles can use different models and tool permissions.

### Run budgets

Run budgets are off by default. Unset or `0` means unlimited, and behavior is unchanged.

| Variable | Caps |
| --- | --- |
| `ARTEX_TASK_BUDGET_TOKENS` | Tokens for a whole task: its planner rounds and all its workers |
| `ARTEX_TASK_BUDGET_TURNS` | Turns for a whole task |
| `ARTEX_INTENT_BUDGET_TOKENS` | Tokens for one worker run (intent) |
| `ARTEX_INTENT_BUDGET_TURNS` | Turns for one worker run |

A child level never gets more than its parent has left: an intent's effective budget is the smaller of its own cap and the task's remaining budget above the wrap-up reserve. A worker is not dispatched when the remaining task budget cannot cover its estimated cost: the average of the task's finished workers, else 50,000 tokens and 10 turns, never above the intent cap.

A normal planner round is only started when the remaining budget covers the planner estimate and the next worker. When the remaining budget reaches the wrap-up reserve (the larger of 5% and 20,000 tokens, and 2 turns), the task enters a forced wrap-up: the planner makes the final goal judgment and may not dispatch new intents or goals, and workers may only write back (`record_fact`, `insert_assets`, `report_finding`, `update_finding_report`). The task then ends `done` if its goals are met, otherwise `timeout`. Once lifetime spend passes the task budget plus the reserve, the final planner round is skipped, so an over-budget task cannot spend more.

Spend already in `llm_usage` (planner, worker, judge and compactor calls) is restored when a task's budget ledger is created, including after a restart: a restored task already inside the wrap-up reserve only has that reserve left, so it wraps up instead of starting another worker. Chat, goal decomposition and side questions are not counted. Per-worker and per-planner averages are not restored (usage rows carry no run boundary), so estimates start from the defaults until a run finishes.

Automatic revival from agent tools refuses timed-out, settling and budget-exhausted tasks. An explicit resume from the console or the chat still works while no run budget is exhausted.

Example:

```
ARTEX_TASK_BUDGET_TOKENS=1000000
ARTEX_TASK_BUDGET_TURNS=400
ARTEX_INTENT_BUDGET_TOKENS=200000
ARTEX_INTENT_BUDGET_TURNS=40
```

Practical floor: below 50,000 task tokens no worker starts; 50,000–70,000 typically gives one worker and then the wrap-up. Pick well above 70,000 for real exploration.

### Ports

| Port | Purpose |
| --- | --- |
| `8787` | Web console, REST API, and server-sent events |
| `8788` | Optional traffic-recording proxy |

### Reverse proxies

The console and realtime event stream share the same origin. Disable response buffering on the reverse proxy so events arrive promptly.

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

Configure the trusted-proxy CIDRs documented in `.env.example` before relying on forwarded client addresses. Trust only proxies you operate. Without that setting, forwarded address headers are ignored and login rate limiting sees the proxy address.

## Working with assessments

1. Configure an LLM provider and review the available agents and tools.
2. Create a task, define its objective, and set the authorized scope.
3. Review approval requests and monitor worker activity, traffic, assets, and findings.
4. Review possible duplicate findings, attach traffic evidence, and inspect the supporting sessions.
5. Retest findings when remediation is ready. Retesting creates a separate session and preserves the original evidence.
6. Generate the task report after reviewing the results.

Manual retest conclusions are `Still reproducible`, `Fixed`, or `Cannot confirm`. Original reports and evidence remain available.

## Multi-provider workers

In **System > LLM Profiles**, configure every provider you want to use. In the system settings, set the concurrent worker count to at least 2 before starting a task; the count applies to subsequently started tasks. In **System > Agents > Worker**, leave the model set to follow the task; a fixed Worker model takes precedence over rotation.

When creating a task, select at least two profiles in **LLM config chain**, arrange their order, and enable **Enable multi-LLM worker rotation**. For an existing task, open its LLM config control, change the switch or the profile order, and save.

Rotation assigns successive worker intents A, B, A, B, regardless of completion order. Separate intents can run concurrently on different providers; each intent keeps its selected provider unless it fails over. Planner and other unbound roles continue using the task's current profile. Turning rotation off restores ordered task-level failover.

An excluded provider is skipped, so an intent pinned to an exhausted profile falls back to the task's current profile instead of retrying it; rotation keeps cycling the whole list and does not rebalance around a dead provider. Saving the chain resets exhausted profiles. Changes do not interrupt in-flight calls. The rotation cursor starts again after a server restart and saving the chain does not reset it; the profile order and switch remain persisted.

Task creation and `PUT /api/tasks/{id}/llm` accept `llm_rotate: true` alongside the ordered `llm_profile_ids`. Omitting `llm_rotate` on an update preserves its value.

## Browser traffic capture

The extension in `extension/` records requests and responses from authenticated browsing and sends them to the local traffic store.

1. Open the browser's extension manager and enable Developer Mode.
2. Load `extension/` as an unpacked extension.
3. In the extension popup, enter the Red URL and API token.
4. Start capture, use the target site normally, then stop capture.

Text request and response bodies are eligible for capture. Binary bodies are skipped, large bodies are truncated, and captured traffic requires authentication before ingestion.

## ScopeSentry asset sync

The **Asset Sync** page imports domains, subdomains, addresses, ports, sites, and endpoints from [ScopeSentry](https://github.com/Autumn-27/ScopeSentry). Enter the server address and API key, select the source project or task, then merge the selected assets into the configured company scope.

## Backup and updates

Create a database backup, optionally including the data directory:

```bash
scripts/backup.sh --with-data --with-keys
scripts/backup.sh --keep 7
```

`--with-keys` also archives `keys/` (`jwt.key` and `secret.key`). Keep that
archive with the dump: credentials stored in the database are sealed with
`secret.key`, so a dump restored without its key cannot decrypt them.

Restore a database dump into the running Compose stack:

```bash
gunzip -c backups/<database-backup>.sql.gz | docker compose exec -T postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"
```

Stored secrets (LLM API keys and proxies, MCP env, task credentials,
notification channel config, the Brave and Tavily search keys, the web search
and global proxies, the execution spec of custom tools, and the evidence
snapshot heads) are encrypted in the database with AES-256-GCM using the key in
`keys/secret.key` (generated at first start, mode 0600, next to `jwt.key`).
**A database backup without that key can no longer restore those secrets**: back
up `keys/` together with the dump, separately. A deployment without a persistent
key directory sets `ARTEX_SECRET_KEY` (32 bytes, base64 or hex, e.g.
`openssl rand -base64 32`) instead. The server refuses to start when the
database holds encrypted secrets and no key is available, or when the key does
not open them. Existing plaintext rows are sealed once at the first start after
the upgrade; no manual step is needed.

Back up before upgrading. To update a checkout with the guided script:

```bash
git pull
./update.sh
```

For a Docker installation, the equivalent manual update is:

```bash
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

The backend applies schema changes at startup. Persistent volumes, `data/`, `keys/`, and `skills/` are not replaced by a Git pull.

### Rotate the keys

Run `scripts/rotate-secrets.sh` when `jwt.key` or `secret.key` may have been exposed:

```bash
# Host install with PostgreSQL: re-encrypts every sealed value and invalidates sessions
ARTEX_PG_DSN="$ARTEX_PG_DSN" scripts/rotate-secrets.sh --key-dir ./keys

# Docker Compose
docker compose exec artex /app/scripts/rotate-secrets.sh --key-dir /app/keys --artex-bin /app/artex
docker compose restart artex
```

The script stages new `jwt.key` and `secret.key` files, re-encrypts every sealed
database value and bumps `auth.password_version` in **one** transaction, and only
then moves the new `secret.key` into place. If the database step fails, neither
key file changes. Every existing session is refused after the restart.

## Development

Start the backend, traffic proxy, and Next.js development server:

```bash
./dev.sh
```

The development console is available at http://localhost:5173. The backend uses port `8787`, and the traffic proxy uses `8788`.

Run components separately when needed:

```bash
go run ./cmd/...
```

```bash
cd web
npm run dev
```

Run checks with:

```bash
go test ./...
cd web && npm run check && npm run build
```

Scan the Go module for known vulnerabilities (the same check CI runs with
[govulncheck](https://go.dev/blog/govulncheck); it uses the Go version in `go.mod`
and reports only vulnerabilities reachable from this module):

```bash
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...
```

The full Go test suite needs a PostgreSQL test database. For a backend-free console preview:

```bash
cd web
NEXT_PUBLIC_MOCK=1 npm run dev
```

## Repository layout

| Path | Contents |
| --- | --- |
| `agent/` | Planning, workers, interactive sessions, and retesting |
| `server/` | HTTP API, task lifecycle, authentication, and embedded console |
| `db/` | PostgreSQL schema and persistence |
| `web/` | Next.js console |
| `intercept/`, `guard/` | Approval and interception controls |
| `traffic/` | Recording proxy and traffic storage |
| `extension/` | Browser traffic-capture extension |
| `skills/` | Bundled security skills |
| `scripts/` | Backup, benchmark, review, and maintenance utilities |

## License and responsible use

Red is licensed under [AGPL-3.0](LICENSE). If you modify it and provide it as a network service, the license requires you to make the corresponding source available to those users.

Use Red only for authorized security testing, research, and isolated lab work. Stay within the agreed scope and rules of engagement. You are responsible for obtaining authorization and complying with applicable law.

Red is provided as is, without warranty. Review automated actions and findings before relying on them.

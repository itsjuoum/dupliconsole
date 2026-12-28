# AGENTS.md — DupliConsole

DupliConsole is a self-hosted Go console for enrolling, monitoring, importing from and optionally controlling Duplicati machines. It combines the remote-control protocol with backup operations, charts, alerts and direct Duplicati HTTP import. The UI is server-rendered with embedded templates and static assets.

This file is the map, not the manual. Read only the module files for the area you are touching. A change that crosses two areas means reading both. When this summary and a module file disagree, the module file wins.

## Where to look

| You are touching | Read |
| --- | --- |
| Packages, request flow, hub, store, config | [docs/agents/architecture.md](docs/agents/architecture.md) |
| Schema, report parsing, charts data, direct import, alerts | [docs/agents/backend-data.md](docs/agents/backend-data.md) |
| Templates, CSS, charts UI, machines table, design rules | [docs/agents/ui.md](docs/agents/ui.md) |
| Levels, per-machine/per-job notification rules, SMTP, ntfy, webhooks | [docs/agents/notifications.md](docs/agents/notifications.md) |
| Auth, CSRF, API keys, secrets, remote actions, Docker and backups | [docs/agents/security-operations.md](docs/agents/security-operations.md) |
| Tests, live integration, agent-browser checks | [docs/agents/testing.md](docs/agents/testing.md) |
| Official Duplicati Console + duplistatus parity checklist | [docs/agents/feature-parity.md](docs/agents/feature-parity.md) |

## Non-negotiables

- **No mock, demo or seeded data in the running console.** Production charts, tables and totals come only from stored Duplicati reports and real operator configuration. Test fixtures live only in tests and temporary directories. See [backend-data.md](docs/agents/backend-data.md).
- **Never run host `sqlite3`, `.backup` or scripts against `data/dupliconsole.db` while the container is running.** Colima/virtiofs with WAL can corrupt the file. Stop the container first, work on a copy, then replace atomically. See [security-operations.md](docs/agents/security-operations.md).
- **Charts must be real data.** No placeholder series, no invented baselines, no decorative bars. Empty ranges stay empty and show a clear empty state. Hover and keyboard focus must expose the exact value. See [ui.md](docs/agents/ui.md).
- **Every chart bar uses the same primary blue except outcome segments**, which use success/warning/failure semantic colours. See [ui.md](docs/agents/ui.md).
- **SMTP transport lives only in `.env`.** The UI stores enablement, default destination and per-machine/per-job overrides. Never store or render SMTP passwords in the database or HTML. See [notifications.md](docs/agents/notifications.md).
- **Notification thresholds are `off`, `info`, `warning`, `error`, `critical`.** Machine overrides apply before job overrides; empty fields inherit. See [notifications.md](docs/agents/notifications.md).
- **`updatesettings` is a full replacement.** Never send it automatically to an agent that reports to another console; keep the administrator confirmation flow. See [architecture.md](docs/agents/architecture.md).
- **Remote actions are opt-in.** `ENABLE_REMOTE_ACTIONS=true` is required; start validates a known backup id and stop only targets a task id started by this console. See [security-operations.md](docs/agents/security-operations.md).
- **Regular users are read-only.** Admin-only pages/actions use `requireAdminPage`/`adminPost`; every list, detail, API, event, alert and chart query must apply the viewer's machine/group grants. Empty grants mean all machines, read-only. See [security-operations.md](docs/agents/security-operations.md).
- **HTML stays CSP-safe.** No inline scripts or inline style attributes. JS may use CSSOM custom properties for positioning. Templates come from `internal/console/web/templates`. See [ui.md](docs/agents/ui.md).
- **CSS uses the existing token palette and light/dark `light-dark()` values.** Keep the interface close to Duplicati's own console: dense tables, quiet chrome, restrained colour. See [ui.md](docs/agents/ui.md).
- **Manual edits preserve existing installs.** Additive schema migrations only; never lead with a destructive reset.

## Essential commands

```bash
# Build and test
go build ./...
go vet ./...
go test ./... -count=1
go test -race ./... -count=1

# Local browser check (do not touch data/ while the container is running)
go run ./cmd/dupliconsole

# Pull the published image and restart the deployment
docker compose pull
docker compose up -d
curl -kfsS https://127.0.0.1:8267/healthz
```

Live stock-agent integration:

```bash
DUPLI_INTEGRATION=1 go test -tags integration -count=1 -v ./test/integration \
  -run TestDockerStockAgentEnrollmentBackupAndRestart -timeout 15m
```

Deployment and data rules live in [security-operations.md](docs/agents/security-operations.md). UI verification rules live in [testing.md](docs/agents/testing.md).

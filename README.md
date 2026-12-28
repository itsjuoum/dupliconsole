# DupliConsole

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](LICENSE)

![DupliConsole backup operations dashboard](docs/images/dashboard.png)

*Example dashboard with synthetic test data.*

DupliConsole is a self-hosted web console for Duplicati agents. It enrolls
machines, displays real backup reports, charts and alerts over Duplicati's
remote-control protocol, and optionally imports history from the Duplicati HTTP
API or pushes managed backup configurations.

It is one Go binary with embedded templates/assets and SQLite. DupliConsole is
an independent project and is not affiliated with, endorsed by, or sponsored by
the Duplicati project or its owners. See [`NOTICE`](NOTICE) and
[`docs/protocol.md`](docs/protocol.md).

## Quick start

Requires Docker with Compose v2.

```bash
cp .env.example .env
mkdir -p data
docker compose pull
docker compose up -d
docker compose logs dupliconsole | grep 'first-run setup'
```

Open the printed `setup_url`, enter the one-time setup token and choose an
administrator password. There is no default password.

`compose.yml` pulls `ghcr.io/itsjuoum/dupliconsole:latest` and loads settings
from `.env` via `env_file`. To build from source locally, use
`docker compose -f compose.dev.yml up -d --build`.

HTTPS is on by default. On first start the container creates a one-year
self-signed certificate under `./data/tls/`, covering localhost, the host name
and local interface IPs, and renews it automatically before expiry. Browsers
show an untrusted-certificate warning until you accept it or supply your own
certificate with `TLS_CERT_FILE`/`TLS_KEY_FILE`. Use
`curl -k https://127.0.0.1:8267/healthz` for local checks. For an HTTPS reverse
proxy, set `TLS_MODE=off` and point the proxy at port `8267`.

Set `BASE_URL` in `.env` when using a fixed hostname, LAN address with a custom
certificate, or reverse-proxy prefix. Data lives in `./data` and runs as UID
`10001`. Stop with `docker compose down`.

## Connect a Duplicati machine

Register an agent against the console URL:

```bash
duplicati-agent run \
  --agent-registration-url "https://console.example.com/remotecontrol/register"
```

New machines wait for approval under **Machines** unless enrolled with a
single-use token from **Settings → Machine enrollment**:

```text
https://console.example.com/remotecontrol/register?enrollment_token=dt1_…
```

The console pushes reporting URLs over `updatesettings`. If an agent still
reports to another console, the push pauses until an administrator confirms it,
because `updatesettings` replaces console-managed backups from the previous
console.

## Configuration

Set these in `.env`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `BASE_URL` | unset | Public origin and optional path prefix, e.g. `https://backups.example.com` |
| `TRUSTED_PROXIES` | `127.0.0.0/8,::1/128` | CIDRs allowed to supply forwarding headers; `none` trusts nobody |
| `TLS_MODE` | `auto` | `auto` generates/renews self-signed HTTPS; `custom` uses supplied files; `off` serves HTTP behind a proxy |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | unset | Custom certificate and key; setting them overrides the generated certificate |
| `ENABLE_REMOTE_ACTIONS` | `false` | Allow start/stop for direct Duplicati connections |
| `SMTP_HOST` / `SMTP_FROM` | unset | Email transport; `SMTP_FROM` is required when `SMTP_HOST` is set |
| `SMTP_PORT` / `SMTP_TLS` | `587` / `true` | SMTP port; port 465 uses implicit TLS, others STARTTLS |
| `SMTP_USER` / `SMTP_PASSWORD` | unset | Optional SMTP credentials, read only from the environment |

`DATA_DIR` defaults to `/data` in Compose and `LISTEN_ADDR` to `:8267`.

## Features

- **Overview and charts:** fleet totals, success rate, outcomes, storage,
  uploaded data, durations, source size, files and versions from stored reports.
- **Machines and jobs:** approvals, aliases, groups, tags, connection status,
  live progress, run history, logs, CSV/JSON exports and SSE updates.
- **Alerts:** severity levels, per-machine/per-group/per-job overrides, ntfy,
  email, signed webhooks, delivery retries, alert cases and PSA ticketing.
- **Accounts and access:** administrator and read-only users, teams,
  invitations, group/machine/backup grants, organizations, OIDC SSO and
  per-user preferences.
- **Two-factor authentication:** TOTP with recovery codes, plus WebAuthn/FIDO2
  passkeys and security keys.
- **Managed backups:** backup configuration templates with encrypted secrets,
  Duplicati `.cfg`/`.json` import, machine variables, assignments and
  remote-control configuration push.
- **Operations:** direct historical import, monitoring profiles, restore-test
  policies/results, configurable retention, local logs and JSON APIs.

## Security notes

- First-run setup uses a one-time random token; passwords use Argon2id.
- Sessions are hashed at rest, `HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS,
  with per-session CSRF tokens; login and setup are rate-limited.
- Connector passwords, notification/webhook secrets, backup configuration
  targets/passphrases, machine variables and TOTP secrets are encrypted at rest
  with AES-256-GCM. SMTP credentials stay only in the environment.
- Regular users are read-only and scoped by grants and organization. Search
  engines are blocked globally with headers, meta tags and `/robots.txt`.
- HTML responses use a strict CSP with no inline scripts or styles.

## Development

```bash
go test ./...
go test -race ./...
go vet ./...
```

The Docker integration test uses a stock Duplicati agent, Caddy TLS proxy and a
real backup:

```bash
DUPLI_INTEGRATION=1 go test -tags integration -count=1 -v ./test/integration -timeout 15m
```

Layout: `cmd/dupliconsole/` entry point, `internal/console/` store and HTTP/UI,
`internal/wsproto/` protocol encryption, `test/integration/` live stack,
`docs/protocol.md` protocol notes.

## Limitations

- Protocol 2 only; no protocol 1 fallback.
- Single console instance (SQLite plus in-memory hub); no HA or horizontal scaling.
- The generated TLS certificate is self-signed and not publicly trusted.
- No managed Microsoft 365/Google Workspace/PostgreSQL backups, storage API
  keys, billing/licensing or eDiscovery features.

## Licensing and attribution

DupliConsole is released under the [MIT + No Capture License 1.1
(MITNC-1.1)](LICENSE), a source-available license (not OSI open source).
Copyright (c) 2026 juoum. Third-party components remain under their own
licenses.

Upstream `duplicati/duplicati` is MIT-licensed. The protocol notes are a
clean-room summary; no upstream C# code was copied. The UI palette and type
scale are adapted from the MIT-licensed `@ship-ui/core@0.27.2` package; the
bundled Inter Tight font is under the SIL Open Font License. No Duplicati brand
assets are included. See [`NOTICE`](NOTICE); this is not legal advice.

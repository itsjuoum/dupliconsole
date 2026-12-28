# Feature parity checklist

This project is expected to cover the official Duplicati Console and duplistatus feature areas. This file is the working inventory: check off only when implemented and tested. Do not claim parity for unchecked items.

## Official Duplicati Console

### Machine management
- [x] Machine list as a table with columns, filters and search
- [x] Online/registered/pending summary
- [x] Approve/reject enrollment requests
- [x] Rename/alias, notes, groups and tags
- [x] Tags filter, tag editing
- [x] Revoke machine
- [x] Direct connector reattachment, collect logs, remote start/stop (opt-in)
- [x] Column chooser with remembered browser selection
- [x] Sort menu (last online, last backup, name, source, destination)
- [x] Multi-select status/tag filters — machine toolbar dropdown checkboxes select multiple statuses and tags (OR within each category), accepting repeated or comma-separated query values alongside search, group, sort and clear
- [x] Machine delete action and cleanup of console reports/alerts
- [ ] License grant/revoke/license column (local console has no licensing)
- [x] Machine deletion and cleanup UI — machine delete action removes console reports, alerts and configuration while leaving Duplicati data untouched (covered under machine delete above)
- [x] Registration Links management tab: reusable links, expiry, use limit, approval option, encrypted stored URL with copy, revoke
- [x] Links carrying backup configurations or a downloadable preload.json — links carry submitted configurations and download a `preload.json` with the agent registration URL
- [ ] Start Session / embedded local Duplicati UI
- [x] Assign Backups / configuration push / machine variables (full-replacement updatesettings with held-back configs and missing-variable warnings)
- [ ] Disable reporting action
- [ ] Storage API key issue/rotate/revoke
- [x] Restore test column and restore test actions — last test/overdue summary column, machine and job restore test panels, manual queue via `restoretest` control command, per-test report page
- [x] Organizations, sub-organizations, organization switcher and context isolation — `organizations` table seeded with root `local` (`DupliConsole`), hierarchical sub-organizations with admin `/organizations` create/rename/delete (root/delete-in-use/cycle guards), machine organization assignment in the machine profile form, sidebar organization switcher cookie, and viewer organization-subtree filtering applied across dashboard, machines, jobs, alerts, cases, events, charts and CSV/JSON exports; integration keys belong to the creating organization and scope machines/alerts/events/acknowledge to that organization's subtree with `organizationId` and `includeSubOrganizations` query support
- [x] User invitations, teams and group/machine/backup visibility — admin `/teams` creates teams with member users and shared group/machine/backup grants unioned with direct grants for effective viewer access; admin `/users` creates one-time invitations with optional email/username, role, expiry (1 hour–30 days), direct group/machine/backup grants and team memberships, optional SMTP email attempt, copyable one-time link reveal, public `/invite/{token}` accept page, accept/revoke/expiry states and invitation list. Local admin + read-only accounts, disable/delete/reset remain.
- [x] Per-backup access grants — `user_backup_grants` and `team_backup_grants` store machine+backup IDs in Users/Teams/Invitations UI. Backup-only grants expose the machine and only granted jobs: jobs list/detail, machine detail runs/jobs/restore tests/charts, alerts, cases, exports, read APIs and dashboard running/recent/events filter by backup; events are hidden on backup-only machines because event rows are machine-scoped. Full machine/group grants continue to expose every backup on the machine; direct and team grants union.
- [x] SSO — OpenID Connect authorization-code flow with PKCE and discovery/JWKS validation; admin Settings panel configures provider label, issuer URL, client ID/secret (encrypted, never rendered), scopes, allowed email domains and auto-provisioning. Login page shows the provider button; callbacks validate state/nonce, signature, issuer, audience, expiry, link identities by issuer/subject or matching email, and auto-provision read-only accounts when enabled. SAML and LDAP are not implemented.
- [x] Confidential processing mode — admin setting sends `reducedreporting=true` in updatesettings, hides/disables configurations, machine variables, link configs and summary reports; local admin can toggle (official console restricts enabling/disabling to support)
- [ ] Subscription/usage/licensing/billing pages
- [x] Summary report scheduling and sub-organization rollups — Daily summary settings choose an organization scope; generator aggregates that organization plus all descendants (machines/online, jobs, runs/outcomes, alerts, overdue, restore failures, source/storage/uploaded, open problems) and renders per-organization rollup lines. New placeholders `{{organization}}`, `{{organizationId}}`, `{{organizationCount}}` and `{{suborganizationRollups}}` work in subject/body templates and the default body includes scope and rollups.

### Backup configurations and managed backups
- [x] Backup configuration templates (source, destination, schedule, retention, encryption) — draft/submit, generated key shown once, encrypted at rest, archive blocked while in use; single-page editor instead of multi-step wizard
- [x] Import Duplicati configuration exports — admin multipart `.cfg`/`.json` upload maps sources, destination, filters, schedule, encryption and advanced options into an encrypted draft; invalid, encrypted `.aes` and oversized files are rejected
- [x] Assign/push configurations to machines and links — machine assignment, link-carried configs assigned on registration, live updatesettings push on change
- [x] Machine variables and missing-variable warnings — plain/secret variables, URL-encoded destination values, secret usage restricted to destination/options, held-back configs preserve last pushed payload
- [ ] Managed Microsoft 365 backups
- [ ] Managed Google Workspace backups
- [ ] Managed PostgreSQL backups
- [ ] Duplicati Storage destination and API keys
- [ ] eDiscovery search/export

### Monitoring, alerts and integrations
- [x] Basic alert center with active/history, acknowledge/resolve
- [x] Alert severity levels info/warning/error/critical
- [x] Per-machine and per-job notification overrides (level, email, ntfy topic)
- [x] SMTP env transport, ntfy, signed webhooks, delivery log/retry
- [x] Alert cases — cases off until enabled, one case per machine/backup/problem, incident/report counts, repeat reports, sibling problem replacement, resolved by clean run/warning/failed transitions/passing restore test/manual/expiry; case ID, history timeline and related alerts
- [x] Monitoring profiles (missed backups, modified-files threshold, duration deviations, preview) — profiles for missed backups, modified-file counts and duration with learning reports, threshold %, tolerance, log-scale normal range, three-report new-level adoption, duration slow-increase sum, filters/name patterns, alerts/case integration and admin replay preview chart with exact hover values; missed intervals use recent inter-arrival gaps rather than per-weekday ranges
- [x] Restore test policies — intervals, automatic/manual frequency, overdue alerts, run-on-connect, send frequency to clients, machine/backup filters and name patterns, oldest-matching priority; due dates from last passing/warning test or first seen. Run-on-connect checks happen on maintenance cadence rather than a dedicated 30-second post-connect timer.
- [x] Alert case timeline/ticketing details — case detail history (opened/reopened/repeated/acknowledged/resolved with incident/source/detail), optional acknowledgement reference, manual resolve note, 30-day expiry and machine-removal resolution, plus generic PSA webhook ticket references/links shown on the case detail page
- [x] Channel delivery health, consecutive-failure auto-pause, test/re-enable flow — auto-pauses a channel after 10 final failed deliveries in a row, blocks new enqueueing while paused, shows Paused in Settings/sidebar, resumes on successful test/save/retry or admin Resume
- [x] Webhook signing secret one-time reveal/rotation, timestamped signature header — rotate generates encrypted `whsec_…` shown once; signs all custom webhooks with `X-Duplicati-Signature: t=…,v1=…` over timestamp+body plus `X-Duplicati-Event`, `X-Duplicati-Delivery`, `X-DupliConsole-Webhook` and legacy headers
- [x] Multiple custom webhooks with Slack/Discord presets — unified `webhooks` table and Settings Webhooks panel allow creating any number of webhooks with presets (Generic/Slack/Discord), encrypted URL and auth headers, editable JSON body templates with documented placeholders, per-webhook event subscriptions and machine/backup/tag filters, test/edit/delete/resume, encrypted tag/signing headers, delivery log/retry and one-time migration of legacy Webhook/Slack/Discord settings
- [x] PSA ticketing (ConnectWise, Autotask, HaloPSA) — generic PSA ticketing webhook implemented with encrypted optional bearer token, ticket.create/ticket.comment/ticket.close case events, reserved ticket reference/url parsing and storage on cases, case detail ticket link, acknowledged-repeat suppression and 3-attempt retry queue in maintenance. Inbound `/integrations/psa/callback` accepts `ticket.closed`/`ticket.acknowledged` (and ignores comment events) using encrypted `X-PSA-Secret`/Bearer auth, acknowledges the matching case by ticket reference or `alertCaseId` with `acknowledgedBy=Ticket` and records the timeline event.
- [ ] Native ConnectWise/Autotask/HaloPSA API clients — generic PSA webhook covers outbound ticket create/comment/close and inbound ticket acknowledgement callbacks; vendor-specific OAuth/API clients and provider payload presets are not yet implemented
- [x] Integration API keys for RMM/PSA and external status reads — separate hash-stored bearer keys (`dci_…`) owned by the creating organization with `machines.read`, `alerts.read` and `alerts.acknowledge` scopes, optional expiry (30/90/365 days), shared rate-limit/revoke handling, one-time reveal and Settings list. Local endpoints under `/integrations/v1`: `GET /identity`, `GET /organizations` (key organization and all sub-organizations), `GET /machines` and `/machines/{id}` (backups, restore test status, last success, open alert counts; detailed open alerts require `alerts.read`), `GET /alerts` (state/machineId/openedSince filters), `POST /alerts/{id}/acknowledge` (reference), and `GET /events` (alert/report and case `alert.opened/repeated/resolved` events with cursor pagination and `since`). List endpoints default to the key organization and accept `organizationId` within the key subtree plus `includeSubOrganizations=true`; DTOs/events carry the actual organization id, name and rootOrganizationId. Structured webhook envelopes still use the local organization root until sub-organization event routing is added.
- [ ] AI analysis/summaries
- [x] Structured webhook event catalog matching official payloads — structured JSON payload option with schemaVersion/id/eventKey/severity/occurredAt/organization/machine/backup/summary/consoleUrl/data, official timestamp/delivery headers, report/restore event keys, per-channel event subscriptions and case alert.opened/repeated/resolved deliveries. Case event rows/delivery rows store and render `sourceEventKey`, `sourceId`, `resolvedBy`, `openedAt` and official `kind` values (e.g. `BackupFailed`), with `sourceEventKey` mapped to the causing report/restore/abnormality event, `sourceId` populated from the causing run/restore test/alert and null for manual/expiry resolutions. Channels support per-channel comma-separated machine, backup and tag filters (all non-empty dimensions must match) applied to both report alert and case event deliveries. Structured envelopes resolve the event machine's organization id/name/rootOrganizationId (including sub-organizations) for both top-level `organization` and `data.organizationId`. Acknowledged cases suppress `alert.repeated` deliveries and integration `/events` repeats until resolution/reopen while still counting reports and still delivering `alert.resolved`.

### Reports and analysis
- [x] Real-data operations charts: outcomes (stacked semantic bars), runs, success rate (line), storage (area), uploaded (bars), duration (line), average duration (line), source size (bars), files (bars), versions (area)
- [x] Chart hover/focus values; outcome bars have no blue focus outline
- [x] 7/14/30/90-day ranges
- [x] Direct historical log import from live Duplicati API
- [x] Available versions as reported (not restore-tested)
- [x] Per-machine chart scope with 7/14/30/90-day controls
- [x] Per-job chart scope on the job detail page — 7/14/30/90-day charts scoped to the run's machine and backup job
- [ ] Advanced reporting / stored report history beyond runs
- [x] Restore test verification results — standalone and backup-embedded restore test reports, failures/source differences, metrics, logs and raw report; passed/warning/failed alerts and overdue case per due date

## duplistatus

### Dashboard and data
- [x] Cards/table dashboard layouts — machines and jobs have Table/Cards layout toggle preserving filters, with compact machine cards and run cards; overview remains stat cards plus tables
- [x] Dashboard totals (servers, jobs, runs, size, storage, uploaded, overdue) — overview cards show machines, jobs, retained runs, latest source size, reported storage, uploaded bytes and active overdue alerts, scoped to the viewer
- [x] Sortable table, auto-refresh, search and group filter — machines have search/tags/group/sort and SSE refresh; jobs has search (backup, machine or id), status/machine/group filters, sort menu (newest, oldest, machine, backup, status, duration, storage, uploaded) and matching CSV/JSON export filters/order, with SSE refresh
- [ ] Server groups (stored on machines; not yet used for access or group totals) — partial: groups drive user access grants, group notification defaults and machine-list group filter; no group-level totals/rollups yet
- [x] Tags
- [x] Aliases, notes
- [x] Server/job detail pages and backup history
- [x] Backup detail with warnings/errors/logs/available versions
- [x] Charts for duration, size, storage, uploaded data, versions
- [x] Duplicati server version shown / old-version highlight — cached latest channel version highlights active machines running an older numeric version on machine list and machine detail pages
- [x] Collect backup logs — direct connector single-server collect with optional connector saving, multi-host bulk collect without saving connectors (up to 50 URLs with shared password/TLS flags and per-host summary event), and single-run CSV/JSON report download
- [x] CSV/JSON export of logs and table data — jobs, events, machines and single-run reports (with operation logs) as CSV/JSON, respecting viewer grants and page filters
- [x] Server detail charts scoped to a job/server — machine charts already scoped to the machine; job detail charts now scoped to machine and backup job
- [x] Collect logs from manually entered hosts without saving connector (bulk host entry) — collect-only single host plus bulk textarea of up to 50 host URLs using shared credentials/TLS flags, no connector saved, summary and failures recorded in Event Logs
- [x] Duplicate server merge UI — machine page admin action merges a source machine's runs, alerts/cases history, restore tests, job/machine rules, tags, variables, config assignments and connector into a target machine and removes the source record without touching Duplicati data
- [x] Card order and table size/column preferences — per-user Preferences stores table row cap (10/25/50/100/200), machine hidden columns and jobs hidden columns (server-rendered hide-col classes on machine and run tables plus inline machines column chooser syncing to `/preferences/columns`), and dashboard section order (summary, totals, chart, live jobs/pending, fleet machines/activity, recent runs) rendered by the Overview template
- [x] Daily summary email scheduling and templates — enablement, UTC send hour, recipients fallback, organization scope with descendant rollups, subject/body placeholders (including organization/organizationId/organizationCount/suborganizationRollups), manual send now, once per UTC day via SMTP env transport
- [x] Notification templates — daily summary subject/body templates, global alert title/body templates and per-channel title/body overrides with title/detail/machine/backup/severity/event/alert/date/time placeholders, plus per-channel event subscriptions
- [x] Ntfy QR code setup — Settings shows a QR code (same-origin PNG endpoint) and subscribe URL for the saved ntfy server/topic
- [x] Duplicati version channel cache/refresh settings — stable/beta/canary/experimental/debug channel selection, cached version/release/checked timestamp/error, manual refresh and maintenance auto-refresh interval settings; reads official signed JSON manifest version line

### Alerts and notifications
- [x] Per-job notification levels (info/warning/error/critical)
- [x] Per-machine and per-job destination overrides
- [x] Overdue checks with interval and tolerance
- [x] Ntfy, email and multiple custom webhooks (Slack/Discord presets), retries, delivery failures pagination/log
- [x] Overdue notification history/“last notification” details — alerts show last notified time, active/history alerts and the notification delivery log with attempts/errors/retry; alert details retain creation/update/resolve/ack times
- [x] Group-level email recipients — group notification defaults (level/email/ntfy) between console defaults and machine/job overrides, editable in Settings per machine group
- [x] Daily summary — same scheduled summary email implementation as above, with manual send and template placeholders
- [x] Notification channel status checks in sidebar — admin sidebar links show ntfy, Email and each enabled/configured webhook by name as On, Off, Incomplete or Paused from saved settings and SMTP env transport
- [x] Per-job schedule weekdays/time-of-day synchronization — direct Duplicati import syncs the schedule repeat interval, UTC time-of-day and weekday rule into job rules (canonicalizing weekday names) while preserving notification preferences; manual job-rule save still supports weekday/time editing
- [x] Overdue checks using weekday/time schedule, not just interval — when schedule time is set, overdue deadline is the next allowed weekday occurrence (UTC) plus tolerance

### Access, administration and platform
- [x] Single admin login, CSRF, setup token
- [x] Two-factor authentication — per-user TOTP setup (QR/manual key, confirmation, encrypted secret) with one-time recovery codes and replay protection; WebAuthn/FIDO2 passkey/security-key registration, removal and sign-in as a second factor after password or SSO, gated by HTTPS/hostname RP configuration
- [x] Built-in HTTPS by default — generates a one-year self-signed certificate under `DATA_DIR/tls` with localhost/hostname/interface-IP SANs, renews within 30 days automatically, supports custom `TLS_CERT_FILE`/`TLS_KEY_FILE`, and `TLS_MODE=off` for reverse proxies
- [x] Multiple users with administrator and read-only roles (custom role sets, invitations and teams still missing)
- [x] Server visibility grants per user/group
- [x] Read/upload API keys with group scope and limits — read, upload and read+upload key scopes, optional group/machine restrictions, per-key requests-per-minute limits with 429/Retry-After, hash-stored and revocable
- [x] API key upload enforcement — `POST /api/v1/upload` requires upload-scoped key, enforces machine/group scope and rate limits, accepts single/array/reports completion reports and flat LogData, and uses normal deduplicating ingestion
- [x] IP allowlists (dashboard and external APIs) — comma-separated IP/CIDR settings for dashboard and API/remote-control paths, enforced before routing with JSON/plain 403s; `/healthz` stays open; admin save refuses a dashboard list that blocks the current address
- [x] Audit log viewer/filter/export/retention — event log viewer with level/category/machine/text search, CSV/JSON export and global retention pruning (no separate audit retention setting yet)
- [x] Application logs viewer/search/export — admin `/logs` viewer over a 1000-entry in-memory server log ring buffer with level/text filters and CSV/JSON export (not persisted across restarts)
- [x] Database backup/restore UI — admin downloads a consistent `VACUUM INTO` SQLite snapshot; restore upload is size-bounded, integrity/table-checked, staged, and swapped in atomically on next restart with stale WAL/SHM removed (no live hot-swap)
- [x] Database cleanup/retention UI beyond settings retention number — Settings database panel can run retention cleanup immediately (runs/events/restore tests/stale enrollments/sessions per configured retention) and clear resolved alert history older than retention while keeping active alerts
- [x] Delete job/server UI — machine delete remains; admin can delete a single run or all console history for a backup job (runs, alerts/deliveries, job rule, restore tests) without touching Duplicati data
- [x] Merge duplicate servers UI — machine page admin merge action moves console data/cases/connector to a target and removes source without touching Duplicati data
- [x] Security settings UI (API keys/IP allowlists/users/audit) — API keys, IP allowlists, users, event/application logs and webhook secret rotation are reachable from Settings/admin pages
- [x] Homepage integration (summary/lastbackup endpoints implemented) — `/api/summary` and `/api/lastbackup/{name}` with read API keys or session
- [x] Localization infrastructure — embedded catalogs for English, French, German, Spanish, Portuguese (PT), Hindi and Simplified Chinese; per-user language preference and Accept-Language negotiation for anonymous auth pages; template `T` helper with English fallback; translated shell/navigation/login/preferences core strings plus localized html `lang` attribute. All seven catalogs are validated against the core key set.
- [ ] Complete locale translation coverage — partial: all seven locales cover page titles, navigation, login, Preferences, dashboard section headings, Machines/Jobs/Alerts/Cases headings, filters, table headers/actions, shared run-table headers/empty state, Settings panel headings (enrollment, retention, direct import, database, allowlists, API keys, registration, group defaults, notifications, webhooks, SSO, PSA, confidentiality, version, daily summary), Preferences password/security labels, machine/job/case detail section headings, key table cell phrases (online/never/no reports/no backup) and JS UI messages (copied/copy failed/live/offline/theme labels) via body data attributes. Remaining long-form help/subtitle text and some table-cell phrases are still English.
- [x] Per-user display/language preferences — `user_preferences` stores theme (system/light/dark), density (comfortable/compact), language (one of the seven supported locales), landing page after sign-in, table row cap (10/25/50/100/200), machine/jobs hidden table columns and dashboard section order. All signed-in users get `/preferences` and a Preferences nav link; the top-bar theme toggle also saves the account theme via `POST /preferences/theme`; theme/density/language apply in the server-rendered shell, landing applies on sign-in without an explicit `next`, and table rows cap machines/jobs/alerts/cases/events lists.

## Current priority

1. Real charts and hover values (done)
2. Machine management table close to official console (done)
3. AGENTS module map and feature checklist (done)
4. Configuration templates, link/machine assignment, push and machine variables (done)
5. Restore test policies, results, alerts and manual restore test actions (done)
6. Alert cases with incident counts, timeline, acknowledgement, manual resolve and expiry (done)
7. Per-job charts, dashboard fleet totals, CSV/JSON exports and event log search/export (done)
8. Monitoring profiles with baseline learning, slow-increase detection and replay preview (done; weekday-specific missed intervals not yet implemented)
9. IP allowlists, application log viewer, webhook secret rotation/timestamped signatures, sidebar channel status and channel auto-pause/resume (done)
10. Group notification defaults and daily summary emails/templates (done)
11. Read/upload API keys, DB backup/restore and cleanup UI, jobs delete/merge UIs, Slack/Discord, structured webhook payload, ntfy QR and group machine filter (done)
12. Next: version-channel checks, localization, organizations/SSO/teams, managed backups, cloud storage/eDiscovery/billing, PSA ticketing, AI summaries, per-channel event subscriptions, bulk log collection, machine/job card layouts and fuller table preferences.

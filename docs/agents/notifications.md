# Notifications and alerts

## Sources

Runs create alerts: backup warning (`warning`), failed (`error`), Fatal result (`critical`), clean success resolves job alerts. Machine checks raise offline, reporting-paused and settings-rejected alerts. Per-job intervals/tolerances raise overdue alerts. Alert fingerprints deduplicate; resolution keeps history.

## Levels

Levels are `off`, `info`, `warning`, `error`, `critical`.

- `info`: clean success
- `warning`: backup warnings, overdue, offline, reporting paused
- `error`: failed backup, interrupted run, rejected settings
- `critical`: Fatal backup result

A notification fires when the alert severity rank is greater than or equal to the resolved threshold. Legacy stored values `all`, `warnings`, `errors` normalize to `info`, `warning`, `error`.

## Inheritance

`Store.ResolveNotifyTarget` applies global defaults, then `machine_notify_rules`, then `job_rules`.

- Empty level/email/topic fields inherit the next level.
- Global default level is stored in `settings` (`notify.default_level`, default `error`).
- Global destination email is stored in UI/DB (`notify.email.to`).
- Global ntfy server/topic/token is stored in UI/DB; token encrypted.
- Machine and job overrides store level, email list and ntfy topic. A job with an empty level inherits the machine; empty machine fields inherit global.

## SMTP

SMTP transport is process configuration only, read from `.env` by `Config`: `SMTP_HOST`, `SMTP_PORT` (default 587), `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_TLS` (default true). Port 465 uses implicit TLS; other ports use STARTTLS when enabled. `SMTP_HOST` requires a valid `SMTP_FROM`.

The UI shows whether env SMTP is ready and only edits enablement and default destination. Machine and job forms override destination email lists. Never write SMTP transport credentials to SQLite or render them in HTML. Old `notify.email.host/port/user/password/from/tls` settings rows are ignored.

## Channels and delivery

- ntfy: POST text to server/topic, optional bearer token, priority/tags headers; topic can be overridden per machine/job.
- Email: SMTP with recipients from resolved target.
- Webhooks (`webhooks`, `store_webhooks.go`, `handlers_webhooks.go`): multiple rows, each with name, preset (`generic`, `slack` or `discord`), encrypted URL, encrypted custom headers (one `Name: Value` line per header, e.g. `Authorization: Bearer …` or `X-API-Key: …`; never rendered), optional JSON `body_template`, enabled flag, event subscription and machine/backup/tag filters. Delivery channel names are `webhook:<id>`. Slack and Discord are no longer separate channel cards: choose the Slack/Discord preset, which defaults to `{"text":"…"}` / `{"content":"…"}`; Generic defaults to the structured payload (`schemaVersion`, `eventKey`, `severity`, `occurredAt`, organization/machine/backup, summary, consoleUrl, data). Custom JSON body templates must render to valid JSON and support `{{title}}`, `{{detail}}`, `{{event}}`, `{{event_key}}`, `{{severity}}`, `{{machine}}`, `{{machine_id}}`, `{{backup}}`, `{{backup_id}}`, `{{kind}}`, `{{alert_id}}`, `{{case_id}}`, `{{incident}}`, `{{source_event_key}}`, `{{source_id}}`, `{{resolved_by}}`, `{{organization}}`, `{{organization_id}}`, `{{organization_name}}`, `{{root_organization_id}}`, `{{timestamp}}`, `{{date}}`, `{{time}}`, `{{console_url}}`, `{{delivery_id}}` and raw `{{json}}`. Settings supports create/edit/test/delete/resume; blank URL/headers on edit keep saved values, `webhook_clear_headers=1` clears headers, and delete removes pending deliveries for that webhook.
- Webhook signing: optional global `notify.webhook.secret` (rotate shows once) signs every custom webhook with official timestamped `X-Duplicati-Signature: t=…,v1=…`, legacy HMAC-SHA256 `X-DupliConsole-Signature: sha256=...`, `X-Duplicati-Event`, `X-Duplicati-Delivery` and `X-DupliConsole-Webhook` headers; no redirects, timeout and response cap. Alert case events/deliveries store `source_event_key`, `source_id`, `resolved_by` and `opened_at`; structured alert `data` uses official kinds (`BackupFailed`, etc.), `openedAt`, `sourceEventKey` (null for manual/expiry), `sourceId` (causing run/restore test, null when none) and `resolvedBy` only on `alert.resolved`.
- Legacy upgrade: `migrateLegacyWebhooks` runs once from `NewServer` (`migration.webhooks` marker) and converts old single Webhook, Slack and Discord settings into webhook rows, preserving encrypted destinations, enabled state, events, filters, legacy payload shape and Slack/Discord title/body templates.
- Per-channel filters: fixed channels keep `notify.<channel>.filter.machines`, `.backups` and `.tags`; webhooks store `filter_machines`/`filter_backups`/`filter_tags` on each row. Filtering applies to both report alert deliveries and alert case event deliveries in `syncAlertNotifications`/`syncCaseEventNotifications`; every non-empty dimension must match (OR within a dimension, case-insensitive exact match against machine id/reported id/name/alias, backup id/name, or machine tag). Empty fields send all events.
- Organization routing in structured payloads: `processDeliveries` resolves the machine's organization (and root organization) and fills `organization.id/name/rootOrganizationId` and `data.organizationId`; sub-organization events carry that child organization while `rootOrganizationId` points to `local`. Test notifications with no machine fall back to the local organization.
- Acknowledged cases: after `AcknowledgeCase`/integration acknowledge, repeat reports still increment case `reports`/timestamps but `syncCaseEventNotifications` marks `alert.repeated` events handled without queueing deliveries, and integration `/events` omits repeats at/after the acknowledgement time. Resolution still delivers `alert.resolved`, and a new incident reopens unacknowledged so subsequent repeats notify again.
- PSA inbound callback: `POST /integrations/psa/callback` authenticated by encrypted `psa.callback_secret` via `X-PSA-Secret` header or bearer token. JSON body `{"event":"ticket.closed"|"ticket.acknowledged","ticketRef":"…"|"alertCaseId":"alc_…","reference":"…"}` acknowledges the matching case as `Ticket` (timeline event and acknowledgement reference); `ticket.comment`/`ticket.updated` return ignored, unknown events return 400 and unknown ticket references return 404.
- PSA ticketing webhook (`psa.enabled`, `psa.url`, `psa.provider_name`, encrypted `psa.token`): `syncPSACaseEvents` queues case opened/reopened → `ticket.create`, repeated → `ticket.comment`, resolved → `ticket.close` in `psa_ticket_events`, suppressing acknowledged comments. `processPSATicketEvents` POSTs JSON with `alertCaseId`, `incident`, `kind`, machine/backup, `sourceEventKey`, `sourceId`, `resolvedBy`, current `ticketRef`/`ticketUrl` and `consoleUrl`, sends optional Bearer auth plus `X-PSA-Event`, retries failed deliveries up to three times with backoff, parses `ticketRef`/`ticketUrl` (or id/url aliases) from create responses and stores them on `alert_cases` for the case detail page.
- `syncAlertNotifications` marks each alert handled even when no channel matches, so enabling a channel later does not replay old alerts.
- `processDeliveries` claims rows in memory, retries failures with backoff (3 attempts by default) and records attempts/errors in `alert_deliveries`. Channel pause keys are `notify.<channel>.paused` (for webhooks, `notify.webhook:<id>.paused`); 10 final failures in a row pause that channel and new alerts skip it until a test/save/resume succeeds.
- Test buttons use last saved settings (webhook test uses the saved row, test payload and its body template/signing headers).

Do not let notification network calls run on request handlers or ingestion; they run in `Server.Maintain` (every minute) and are serialized by `maintMu`.

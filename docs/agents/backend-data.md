# Backend data and ingestion

## Rules

- Production data comes only from real agents, real direct imports and operator settings. Never add a demo seeder or fake fallback data.
- Tests may use synthetic fixtures only in `internal/console/*_test.go` and temporary directories.
- Schema changes are additive (`ensureColumn` migrations, new tables) and preserve existing data.
- Run ingestion is serialized with `Store.ingestMu`; duplicate activity/completion reports update the same run.

## Run model

A run is keyed by machine, backup id, operation and start time within a 10-second window. Activity snapshots fill progress/logs. Completion reports finalize status/result, logs, metrics and available versions.

Captured completion fields include `BytesTotal`/`FilesTotal` (source size/count), `StorageBytes` (destination size), `UploadedBytes`, `Warnings`/`Errors` with counts, `AvailableVersions`, `AvailableCount`, `DuplicatiVersion`. On completion, examined files/size also fill processed fields so completed runs do not show zero live progress.

Outcome mapping: `Success` clean, `Warning` warning, `Error`/`Fatal` failed, exception failed. Fatal result raises a `critical` alert; other failures raise `error`. A clean success resolves active job alerts.

Restore test reports are stored separately from backup runs in `restore_tests` (standalone `RestoreTest` completion reports and `Data.RestoreTestResults` embedded in backup reports; deterministic id deduplicates both deliveries). Restore test activity snapshots are ignored. Fields include status `passed`/`warning`/`failed`, tested version, mode/seed, files tested/passed/failed/skipped, restored/downloaded bytes, remote volumes, stopped-early/database-recreated flags, failures/source-difference JSON, warnings/errors/logs and raw report JSON. `passed` and `warning` move the policy due date; `failed` does not. A clean pass resolves active failed/warning and overdue alerts; warning/failed create alerts and passed adds an info event only when the notification level allows info. `Prune` removes old restore tests with runs/events.

## Tables

- `machines`: identity, connection/settings state, alias, notes, group.
- `machine_tags`: lower-case tag labels.
- `runs`: all report metrics and logs (backup runs only; restore tests live separately).
- `restore_tests`: restore test verification results, failures and raw reports.
- `restore_test_policies`: intervals, frequencies, actions, filters and name patterns; oldest matching filtered policy wins, otherwise oldest all-backups policy.
- `monitoring_profiles`: missed/modified-files/duration profiles with learning reports, threshold %, tolerance, filters and patterns; alerts stay tied to `monitor:<profile>:<machine>:<backup>:*` fingerprints.
- `job_rules`: per-job notify level, email/ntfy overrides, schedule interval and tolerance.
- `group_notify_rules`: per-machine-group notify level, email/ntfy overrides (applied after global defaults and before machine/job overrides).
- `machine_notify_rules`: per-machine notify level, email/ntfy overrides.
- `alerts`: active and resolved alert history.
- `alert_cases`, `alert_case_events`: per-machine/backup/problem cases with incident/report counts and the timeline of opened, reopened, repeated, acknowledged and resolved events.
- `alert_deliveries`: notification retry queue and delivery log; also stores self-contained event rows (event key, title/detail/severity, machine/backup, kind, case id/incident) for report/restore and alert-case event deliveries.
- `connectors`: direct API URL, flags and encrypted password.
- `api_keys`: hashed read keys.
- `events`: operational event log.

## Charts data

`Store.RunsSince` and `Store.LatestRunsByMachine` avoid log blobs. `buildMetrics` derives daily buckets for the selected window:

- outcomes (stacked bars), runs (bars), success rate (line), destination storage (area, latest per job carried forward), uploaded bytes (bars), total duration (line), average duration (line), source bytes (bars), files (bars), available versions (area, latest per job carried forward).
- Per-machine charts use `RunsSinceMachine` and `StateBeforeMachine`. Job-level chart scoping is not implemented yet.
- Captured change counters: `ModifiedFiles + AddedFiles + DeletedFiles` feed the optional changed-files threshold and slow-backup monitoring alerts.
- Storage/versions before the window are loaded so carried values are correct on day one.
- No synthetic points are generated. Empty days have zero-height bars, and charts with no data show an empty state.
- Hover/focus values are stored on bars as `data-chart-label` and `data-chart-value`.

## Direct import

- Login with `Password`; keep the returned bearer token in memory only.
- `serverSettingsMachineID` is optional; many 2.4 servers omit `machine-id`.
- Logs are read from `/api/v1/backup/{id}/log?pagesize=999`. Entries are flat JSON results, not `Data`/`Extra` wrappers.
- The importer wraps flat results, sets the backup id to `DB-<numeric id>`, preserves existing job notification overrides, and skips duplicate runs.
- Public import test coverage lives in `features_test.go`; do not commit credentials or direct-server data.

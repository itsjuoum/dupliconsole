package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	StatusPending = "pending"
	StatusActive  = "active"
	StatusRevoked = "revoked"

	enrollPending  = "pending"
	enrollApproved = "approved"
	enrollRejected = "rejected"
	enrollExpired  = "expired"

	RunRunning     = "running"
	RunSuccess     = "success"
	RunWarning     = "warning"
	RunFailed      = "failed"
	RunInterrupted = "interrupted"
)

var (
	ErrNotFound              = errors.New("not found")
	ErrTokenInvalid          = errors.New("enrollment token is invalid or expired")
	ErrTokenUsed             = errors.New("enrollment token has already been used")
	ErrTokenApprovalRequired = errors.New("enrollment link requires administrator approval")
	ErrAlreadySetup          = errors.New("administrator is already configured")
	ErrEnrollExpired         = errors.New("enrollment has expired")
	ErrEnrollState           = errors.New("enrollment is not pending")
)

const DefaultOrganizationID = "local"

// Store is the SQLite persistence layer. A single connection serializes all
// access, which keeps SQLite lock handling out of the request code.
type Store struct {
	db       *sql.DB
	path     string
	ingestMu sync.Mutex
}

func OpenStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dataDir, 0o700)
	if err := ApplyPendingRestore(dataDir); err != nil {
		return nil, fmt.Errorf("apply pending database restore: %w", err)
	}
	dbPath := filepath.Join(dataDir, "dupliconsole.db")
	dsn := "file:" + dbPath + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	for _, col := range []struct{ table, name, def string }{
		{"machines", "reporting_state", "TEXT NOT NULL DEFAULT ''"},
		{"machines", "alias", "TEXT NOT NULL DEFAULT ''"},
		{"machines", "notes", "TEXT NOT NULL DEFAULT ''"},
		{"machines", "group_name", "TEXT NOT NULL DEFAULT ''"},
		{"machines", "organization_id", "TEXT NOT NULL DEFAULT 'local'"},
		{"runs", "storage_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"runs", "uploaded_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"runs", "available_versions", "TEXT NOT NULL DEFAULT '[]'"},
		{"runs", "duplicati_version", "TEXT NOT NULL DEFAULT ''"},
		{"runs", "warnings_count", "INTEGER NOT NULL DEFAULT 0"},
		{"runs", "errors_count", "INTEGER NOT NULL DEFAULT 0"},
		{"runs", "warnings_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"runs", "errors_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"runs", "available_count", "INTEGER NOT NULL DEFAULT 0"},
		{"runs", "modified_files", "INTEGER NOT NULL DEFAULT 0"},
		{"alerts", "notified_at", "TEXT"},
		{"job_rules", "email_to", "TEXT NOT NULL DEFAULT ''"},
		{"job_rules", "ntfy_topic", "TEXT NOT NULL DEFAULT ''"},
		{"job_rules", "modified_files_threshold", "INTEGER NOT NULL DEFAULT 0"},
		{"job_rules", "duration_alert_percent", "INTEGER NOT NULL DEFAULT 0"},
		{"job_rules", "schedule_days", "TEXT NOT NULL DEFAULT ''"},
		{"job_rules", "schedule_time", "TEXT NOT NULL DEFAULT ''"},
		{"enrollment_tokens", "token_encrypted", "TEXT NOT NULL DEFAULT ''"},
		{"enrollment_tokens", "requires_approval", "INTEGER NOT NULL DEFAULT 0"},
		{"enrollment_tokens", "max_uses", "INTEGER NOT NULL DEFAULT 1"},
		{"enrollment_tokens", "uses", "INTEGER NOT NULL DEFAULT 0"},
		{"enrollment_tokens", "revoked_at", "TEXT"},
		{"enrollments", "token_id", "INTEGER NOT NULL DEFAULT 0"},
		{"api_keys", "machines_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"api_keys", "groups_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"api_keys", "rate_limit_per_minute", "INTEGER NOT NULL DEFAULT 0"},
		{"api_keys", "expires_at", "TEXT"},
		{"api_keys", "organization_id", "TEXT NOT NULL DEFAULT 'local'"},
		{"alert_deliveries", "title", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "detail", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "severity", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "machine_id", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "machine_name", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "backup_id", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "backup_name", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "kind", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "case_id", "INTEGER NOT NULL DEFAULT 0"},
		{"alert_deliveries", "incident", "INTEGER NOT NULL DEFAULT 0"},
		{"alert_deliveries", "source_event_key", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "source_id", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "resolved_by", "TEXT NOT NULL DEFAULT ''"},
		{"alert_deliveries", "opened_at", "TEXT"},
		{"alert_case_events", "source_id", "TEXT NOT NULL DEFAULT ''"},
		{"alert_case_events", "notified_at", "TEXT"},
		{"user_preferences", "machine_hidden_columns", "TEXT NOT NULL DEFAULT ''"},
		{"user_preferences", "job_hidden_columns", "TEXT NOT NULL DEFAULT ''"},
		{"user_preferences", "dashboard_order", "TEXT NOT NULL DEFAULT 'summary,totals,chart,live,fleet,recent'"},
		{"user_invitations", "backup_grants_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"users", "email", "TEXT NOT NULL DEFAULT ''"},
		{"users", "totp_secret_encrypted", "TEXT NOT NULL DEFAULT ''"},
		{"users", "totp_enabled", "INTEGER NOT NULL DEFAULT 0"},
		{"users", "totp_last_used_step", "INTEGER NOT NULL DEFAULT 0"},
		{"alert_cases", "ticket_provider", "TEXT NOT NULL DEFAULT ''"},
		{"alert_cases", "ticket_ref", "TEXT NOT NULL DEFAULT ''"},
		{"alert_cases", "ticket_url", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumn(db, col.table, col.name, col.def); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate %s.%s: %w", col.table, col.name, err)
		}
	}
	if _, err := db.Exec(`INSERT OR IGNORE INTO organizations(id, name, parent_id, created_at) VALUES(?, 'DupliConsole', '', ?)`, DefaultOrganizationID, nowText(time.Now().UTC())); err != nil {
		db.Close()
		return nil, fmt.Errorf("seed default organization: %w", err)
	}
	if err := migrateLegacyAdmin(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate legacy administrator: %w", err)
	}
	if _, err := db.Exec(`UPDATE enrollment_tokens SET uses = 1 WHERE used_at IS NOT NULL AND uses = 0`); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate enrollment token uses: %w", err)
	}
	var caseNotifyMigrated int
	_ = db.QueryRow(`SELECT COUNT(*) FROM settings WHERE key = 'migration.case_events_notified'`).Scan(&caseNotifyMigrated)
	if caseNotifyMigrated == 0 {
		_, _ = db.Exec(`UPDATE alert_case_events SET notified_at = ts WHERE notified_at IS NULL`)
		_, _ = db.Exec(`INSERT OR IGNORE INTO settings(key, value) VALUES('migration.case_events_notified', '1')`)
	}
	_ = os.Chmod(dbPath, 0o600)
	return &Store{db: db, path: dbPath}, nil
}

// migrateLegacyAdmin copies the single-admin tables into the multi-user tables
// once, keeping the id=1/admin so existing sessions remain valid.
func migrateLegacyAdmin(db *sql.DB) error {
	var users int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
		return err
	}
	if users > 0 {
		return nil
	}
	var hash, created string
	err := db.QueryRow(`SELECT password_hash, created_at FROM admins WHERE id = 1`).Scan(&hash, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO users(id, username, password_hash, role, created_at) VALUES(1, 'admin', ?, 'admin', ?)`, hash, created); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO user_sessions(id_hash, user_id, csrf, created_at, expires_at)
		SELECT id_hash, admin_id, csrf, created_at, expires_at FROM sessions WHERE admin_id IN (SELECT id FROM users)`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Close() error { return s.db.Close() }

// ensureColumn adds a column to an existing table created by an older build.
// Only internal, constant table/column definitions are passed here.
func ensureColumn(db *sql.DB, table, column, definition string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if found {
		return nil
	}
	_, err = db.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition)
	return err
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  created_at TEXT NOT NULL,
  disabled_at TEXT,
  last_login_at TEXT,
  totp_secret_encrypted TEXT NOT NULL DEFAULT '',
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_last_used_step INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS user_sso_identities (
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  PRIMARY KEY (issuer, subject)
);
CREATE TABLE IF NOT EXISTS user_sessions (
  id_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);
CREATE TABLE IF NOT EXISTS user_recovery_codes (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, code_hash)
);
CREATE TABLE IF NOT EXISTS user_webauthn_credentials (
  credential_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  credential_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_user_webauthn_user ON user_webauthn_credentials(user_id);
CREATE TABLE IF NOT EXISTS user_grants (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK(scope IN ('group','machine')),
  value TEXT NOT NULL,
  PRIMARY KEY (user_id, scope, value)
);
CREATE TABLE IF NOT EXISTS user_backup_grants (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  backup_id TEXT NOT NULL,
  PRIMARY KEY (user_id, machine_id, backup_id)
);
CREATE TABLE IF NOT EXISTS team_backup_grants (
  team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  backup_id TEXT NOT NULL,
  PRIMARY KEY (team_id, machine_id, backup_id)
);
CREATE TABLE IF NOT EXISTS teams (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS team_members (
  team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (team_id, user_id)
);
CREATE TABLE IF NOT EXISTS team_grants (
  team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK(scope IN ('group','machine')),
  value TEXT NOT NULL,
  PRIMARY KEY (team_id, scope, value)
);
CREATE TABLE IF NOT EXISTS user_invitations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'user',
  token_hash TEXT UNIQUE NOT NULL,
  token_prefix TEXT NOT NULL DEFAULT '',
  grants_json TEXT NOT NULL DEFAULT '[]',
  backup_grants_json TEXT NOT NULL DEFAULT '[]',
  teams_json TEXT NOT NULL DEFAULT '[]',
  created_by INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  accepted_at TEXT,
  accepted_by INTEGER NOT NULL DEFAULT 0,
  revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS user_preferences (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  theme TEXT NOT NULL DEFAULT 'system',
  density TEXT NOT NULL DEFAULT 'comfortable',
  language TEXT NOT NULL DEFAULT 'en',
  landing TEXT NOT NULL DEFAULT 'dashboard',
  table_rows INTEGER NOT NULL DEFAULT 200,
  machine_hidden_columns TEXT NOT NULL DEFAULT '',
  job_hidden_columns TEXT NOT NULL DEFAULT '',
  dashboard_order TEXT NOT NULL DEFAULT 'summary,totals,chart,live,fleet,recent',
  updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS server_keys (
  public_key_hash TEXT PRIMARY KEY,
  private_key_pem TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  obtained TEXT NOT NULL,
  expiry TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS enrollments (
  id TEXT PRIMARY KEY,
  machine_id TEXT NOT NULL,
  machine_name TEXT NOT NULL,
  install_id TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  package_type TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL,
  public_base TEXT NOT NULL,
  token_id INTEGER NOT NULL DEFAULT 0,
  claim_hash TEXT UNIQUE NOT NULL,
  status_hash TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  approved_at TEXT,
  rejected_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_enrollments_machine ON enrollments(machine_id, status);
CREATE INDEX IF NOT EXISTS idx_enrollments_status ON enrollments(status, expires_at);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  label TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  token_prefix TEXT NOT NULL,
  token_encrypted TEXT NOT NULL DEFAULT '',
  requires_approval INTEGER NOT NULL DEFAULT 0,
  max_uses INTEGER NOT NULL DEFAULT 1,
  uses INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  used_by_machine TEXT NOT NULL DEFAULT '',
  used_reported_id TEXT NOT NULL DEFAULT '',
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  parent_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS machines (
  id TEXT PRIMARY KEY,
  reported_machine_id TEXT NOT NULL,
  machine_name TEXT NOT NULL,
  install_id TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  package_type TEXT NOT NULL DEFAULT '',
  group_name TEXT NOT NULL DEFAULT '',
  organization_id TEXT NOT NULL DEFAULT 'local',
  status TEXT NOT NULL,
  token_id TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  approved_at TEXT NOT NULL,
  last_connected_at TEXT,
  last_seen_at TEXT,
  last_disconnected_at TEXT,
  last_error TEXT NOT NULL DEFAULT '',
  settings_version INTEGER NOT NULL DEFAULT 0,
  settings_acked_version INTEGER,
  settings_acked_at TEXT,
  reporting_state TEXT NOT NULL DEFAULT '',
  settings_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_machines_reported ON machines(reported_machine_id, status);

CREATE TABLE IF NOT EXISTS machine_tags (
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  tag TEXT NOT NULL,
  PRIMARY KEY (machine_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_machine_tags_tag ON machine_tags(tag);

CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  label TEXT NOT NULL,
  key_hash TEXT UNIQUE NOT NULL,
  prefix TEXT NOT NULL,
  scope TEXT NOT NULL,
  machines_json TEXT NOT NULL DEFAULT '[]',
  groups_json TEXT NOT NULL DEFAULT '[]',
  organization_id TEXT NOT NULL DEFAULT 'local',
  rate_limit_per_minute INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS connectors (
  machine_id TEXT PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  url TEXT NOT NULL,
  allow_self_signed INTEGER NOT NULL DEFAULT 0,
  allow_http INTEGER NOT NULL DEFAULT 0,
  password TEXT NOT NULL DEFAULT '',
  last_collect_at TEXT,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_configs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  target_url_encrypted TEXT NOT NULL DEFAULT '',
  sources_json TEXT NOT NULL DEFAULT '[]',
  filters_json TEXT NOT NULL DEFAULT '[]',
  settings_encrypted TEXT NOT NULL DEFAULT '',
  passphrase_encrypted TEXT NOT NULL DEFAULT '',
  auto_passphrase INTEGER NOT NULL DEFAULT 0,
  schedule_time TEXT NOT NULL DEFAULT '',
  schedule_repeat TEXT NOT NULL DEFAULT '',
  schedule_rule TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_config_assignments (
  config_id INTEGER NOT NULL REFERENCES backup_configs(id) ON DELETE CASCADE,
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (config_id, machine_id)
);
CREATE INDEX IF NOT EXISTS idx_config_assignments_machine ON backup_config_assignments(machine_id);

CREATE TABLE IF NOT EXISTS link_backup_configs (
  token_id INTEGER NOT NULL REFERENCES enrollment_tokens(id) ON DELETE CASCADE,
  config_id INTEGER NOT NULL REFERENCES backup_configs(id) ON DELETE CASCADE,
  PRIMARY KEY (token_id, config_id)
);

CREATE TABLE IF NOT EXISTS machine_variables (
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  value_encrypted TEXT NOT NULL,
  is_secret INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (machine_id, name)
);

CREATE TABLE IF NOT EXISTS backup_config_pushes (
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  config_id INTEGER NOT NULL REFERENCES backup_configs(id) ON DELETE CASCADE,
  payload_encrypted TEXT NOT NULL,
  pushed_at TEXT NOT NULL,
  PRIMARY KEY (machine_id, config_id)
);

CREATE TABLE IF NOT EXISTS restore_test_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  interval_minutes INTEGER NOT NULL,
  frequency_minutes INTEGER NOT NULL DEFAULT 0,
  alert_overdue INTEGER NOT NULL DEFAULT 1,
  run_on_connect INTEGER NOT NULL DEFAULT 0,
  send_frequency INTEGER NOT NULL DEFAULT 1,
  machines_json TEXT NOT NULL DEFAULT '[]',
  backups_json TEXT NOT NULL DEFAULT '[]',
  machine_pattern TEXT NOT NULL DEFAULT '',
  backup_pattern TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  learning_reports INTEGER NOT NULL DEFAULT 7,
  threshold_percent INTEGER NOT NULL DEFAULT 30,
  tolerance INTEGER NOT NULL DEFAULT 3,
  machines_json TEXT NOT NULL DEFAULT '[]',
  backups_json TEXT NOT NULL DEFAULT '[]',
  machine_pattern TEXT NOT NULL DEFAULT '',
  backup_pattern TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS restore_tests (
  id TEXT PRIMARY KEY,
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  backup_id TEXT NOT NULL,
  backup_name TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  ended_at TEXT NOT NULL,
  status TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT '',
  tested_version INTEGER NOT NULL DEFAULT 0,
  seed INTEGER NOT NULL DEFAULT 0,
  files_tested INTEGER NOT NULL DEFAULT 0,
  files_passed INTEGER NOT NULL DEFAULT 0,
  files_failed INTEGER NOT NULL DEFAULT 0,
  files_skipped INTEGER NOT NULL DEFAULT 0,
  bytes_restored INTEGER NOT NULL DEFAULT 0,
  bytes_downloaded INTEGER NOT NULL DEFAULT 0,
  remote_volumes INTEGER NOT NULL DEFAULT 0,
  database_recreated INTEGER NOT NULL DEFAULT 0,
  stopped_early INTEGER NOT NULL DEFAULT 0,
  error_message TEXT NOT NULL DEFAULT '',
  warnings_json TEXT NOT NULL DEFAULT '[]',
  errors_json TEXT NOT NULL DEFAULT '[]',
  failures_json TEXT NOT NULL DEFAULT '[]',
  source_diff_json TEXT NOT NULL DEFAULT '[]',
  logs_json TEXT NOT NULL DEFAULT '[]',
  report_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_restore_tests_machine ON restore_tests(machine_id, backup_id, ended_at DESC);

CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  backup_id TEXT NOT NULL,
  backup_name TEXT NOT NULL DEFAULT '',
  operation TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  status TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT '',
  error_message TEXT NOT NULL DEFAULT '',
  phase TEXT NOT NULL DEFAULT '',
  progress REAL NOT NULL DEFAULT 0,
  files_processed INTEGER NOT NULL DEFAULT 0,
  bytes_processed INTEGER NOT NULL DEFAULT 0,
  files_total INTEGER NOT NULL DEFAULT 0,
  bytes_total INTEGER NOT NULL DEFAULT 0,
  counting_files INTEGER NOT NULL DEFAULT 0,
  current_file TEXT NOT NULL DEFAULT '',
  current_file_offset INTEGER NOT NULL DEFAULT 0,
  active_transfers INTEGER NOT NULL DEFAULT 0,
  backend_events INTEGER NOT NULL DEFAULT 0,
  log_entries INTEGER NOT NULL DEFAULT 0,
  modified_files INTEGER NOT NULL DEFAULT 0,
  recent_logs TEXT NOT NULL DEFAULT '[]',
  completion_logs TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_machine ON runs(machine_id, started_at DESC);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  level TEXT NOT NULL,
  category TEXT NOT NULL,
  machine_id TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);

CREATE TABLE IF NOT EXISTS job_rules (
  machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  backup_id TEXT NOT NULL,
  backup_name TEXT NOT NULL DEFAULT '',
  notify_mode TEXT NOT NULL DEFAULT '',
  email_to TEXT NOT NULL DEFAULT '',
  ntfy_topic TEXT NOT NULL DEFAULT '',
  modified_files_threshold INTEGER NOT NULL DEFAULT 0,
  duration_alert_percent INTEGER NOT NULL DEFAULT 0,
  schedule_minutes INTEGER NOT NULL DEFAULT 0,
  tolerance_minutes INTEGER NOT NULL DEFAULT 60,
  schedule_days TEXT NOT NULL DEFAULT '',
  schedule_time TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (machine_id, backup_id)
);

CREATE TABLE IF NOT EXISTS group_notify_rules (
  group_name TEXT PRIMARY KEY,
  notify_level TEXT NOT NULL DEFAULT '',
  email_to TEXT NOT NULL DEFAULT '',
  ntfy_topic TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS machine_notify_rules (
  machine_id TEXT PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
  notify_level TEXT NOT NULL DEFAULT '',
  email_to TEXT NOT NULL DEFAULT '',
  ntfy_topic TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fingerprint TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  machine_id TEXT NOT NULL DEFAULT '',
  backup_id TEXT NOT NULL DEFAULT '',
  backup_name TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  acknowledged_at TEXT,
  resolved_at TEXT,
  notified_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_machine ON alerts(machine_id, backup_id);

CREATE TABLE IF NOT EXISTS alert_cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_key TEXT UNIQUE NOT NULL,
  machine_id TEXT NOT NULL,
  machine_name TEXT NOT NULL DEFAULT '',
  backup_id TEXT NOT NULL,
  backup_name TEXT NOT NULL DEFAULT '',
  problem TEXT NOT NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  incident INTEGER NOT NULL DEFAULT 1,
  reports INTEGER NOT NULL DEFAULT 1,
  opened_at TEXT NOT NULL,
  last_reported_at TEXT NOT NULL,
  resolved_at TEXT,
  resolved_reason TEXT NOT NULL DEFAULT '',
  acknowledged_at TEXT,
  acknowledged_by TEXT NOT NULL DEFAULT '',
  acknowledged_ref TEXT NOT NULL DEFAULT '',
  ticket_provider TEXT NOT NULL DEFAULT '',
  ticket_ref TEXT NOT NULL DEFAULT '',
  ticket_url TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_cases_status ON alert_cases(status, last_reported_at DESC);
CREATE INDEX IF NOT EXISTS idx_alert_cases_machine ON alert_cases(machine_id, backup_id);

CREATE TABLE IF NOT EXISTS alert_case_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL REFERENCES alert_cases(id) ON DELETE CASCADE,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,
  incident INTEGER NOT NULL DEFAULT 1,
  source TEXT NOT NULL DEFAULT '',
  source_id TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  notified_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_case_events_case ON alert_case_events(case_id, ts DESC, id DESC);

CREATE TABLE IF NOT EXISTS webhooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  preset TEXT NOT NULL DEFAULT 'generic',
  url TEXT NOT NULL,
  headers TEXT NOT NULL DEFAULT '',
  body_template TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  events TEXT NOT NULL DEFAULT '',
  filter_machines TEXT NOT NULL DEFAULT '',
  filter_backups TEXT NOT NULL DEFAULT '',
  filter_tags TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS psa_ticket_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id INTEGER NOT NULL UNIQUE,
  case_id INTEGER NOT NULL,
  event_key TEXT NOT NULL,
  incident INTEGER NOT NULL DEFAULT 0,
  ts TEXT NOT NULL,
  source_event_key TEXT NOT NULL DEFAULT '',
  source_id TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_psa_ticket_events_due ON psa_ticket_events(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS alert_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL DEFAULT 0,
  event TEXT NOT NULL DEFAULT 'alert',
  channel TEXT NOT NULL,
  target TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  last_error TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  machine_id TEXT NOT NULL DEFAULT '',
  machine_name TEXT NOT NULL DEFAULT '',
  backup_id TEXT NOT NULL DEFAULT '',
  backup_name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',
  case_id INTEGER NOT NULL DEFAULT 0,
  incident INTEGER NOT NULL DEFAULT 0,
  source_event_key TEXT NOT NULL DEFAULT '',
  source_id TEXT NOT NULL DEFAULT '',
  resolved_by TEXT NOT NULL DEFAULT '',
  opened_at TEXT,
  created_at TEXT NOT NULL,
  sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_due ON alert_deliveries(status, next_attempt_at);
`

// dbTimeLayout is fixed-width so SQLite text comparisons (range filters,
// retention cutoffs, ordering) match chronological order.
const dbTimeLayout = "2006-01-02T15:04:05.000000000Z"

func nowText(t time.Time) string { return t.UTC().Format(dbTimeLayout) }

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, _ = time.Parse(time.RFC3339, s)
	}
	return t.UTC()
}

func parseTimePtr(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTime(ns.String)
	return &t
}

func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// EnsureSecret returns a persistent 32-byte random secret stored base64url in
// settings under key, creating it on first use.
func (s *Store) EnsureSecret(ctx context.Context, key string) ([]byte, error) {
	if v, ok, err := s.GetSetting(ctx, key); err != nil {
		return nil, err
	} else if ok {
		if b, err := base64.RawURLEncoding.DecodeString(v); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := s.SetSetting(ctx, key, base64.RawURLEncoding.EncodeToString(b)); err != nil {
		return nil, err
	}
	return b, nil
}

// --- enrollment tokens ---

type EnrollmentToken struct {
	ID               int64
	Label            string
	Prefix           string
	Encrypted        string
	RequiresApproval bool
	MaxUses          int
	Uses             int
	CreatedAt        time.Time
	ExpiresAt        time.Time
	UsedAt           *time.Time
	UsedBy           string
	UsedReported     string
	RevokedAt        *time.Time
}

func (t EnrollmentToken) Used() bool { return t.Uses > 0 || t.UsedAt != nil }
func (t EnrollmentToken) Expired(now time.Time) bool {
	return !t.ExpiresAt.After(now)
}
func (t EnrollmentToken) Exhausted() bool {
	return t.MaxUses > 0 && t.Uses >= t.MaxUses
}
func (t EnrollmentToken) Active(now time.Time) bool {
	return t.RevokedAt == nil && !t.Expired(now) && !t.Exhausted()
}

type EnrollmentLink struct {
	Label            string
	TokenHash        string
	Prefix           string
	Encrypted        string
	RequiresApproval bool
	MaxUses          int
	Now              time.Time
	Expires          time.Time
}

func (s *Store) CreateEnrollmentLink(ctx context.Context, in EnrollmentLink) (EnrollmentToken, error) {
	approval := 0
	if in.RequiresApproval {
		approval = 1
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO enrollment_tokens(label, token_hash, token_prefix, token_encrypted, requires_approval, max_uses, uses, created_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		in.Label, in.TokenHash, in.Prefix, in.Encrypted, approval, in.MaxUses, nowText(in.Now), nowText(in.Expires))
	if err != nil {
		return EnrollmentToken{}, err
	}
	id, _ := res.LastInsertId()
	return EnrollmentToken{ID: id, Label: in.Label, Prefix: in.Prefix, Encrypted: in.Encrypted, RequiresApproval: in.RequiresApproval, MaxUses: in.MaxUses, CreatedAt: in.Now.UTC(), ExpiresAt: in.Expires.UTC()}, nil
}

// CreateEnrollmentToken is the legacy single-use, auto-enroll link creator.
func (s *Store) CreateEnrollmentToken(ctx context.Context, label, tokenHash, prefix string, now, expires time.Time) (EnrollmentToken, error) {
	return s.CreateEnrollmentLink(ctx, EnrollmentLink{Label: label, TokenHash: tokenHash, Prefix: prefix, MaxUses: 1, Now: now, Expires: expires})
}

const tokenCols = `id, label, token_prefix, token_encrypted, requires_approval, max_uses, uses, created_at, expires_at, used_at, used_by_machine, used_reported_id, revoked_at`

func scanEnrollmentToken(sc interface{ Scan(...any) error }) (EnrollmentToken, error) {
	var t EnrollmentToken
	var approval int
	var created, expires string
	var used, revoked sql.NullString
	err := sc.Scan(&t.ID, &t.Label, &t.Prefix, &t.Encrypted, &approval, &t.MaxUses, &t.Uses, &created, &expires, &used, &t.UsedBy, &t.UsedReported, &revoked)
	if err != nil {
		return t, err
	}
	t.RequiresApproval = approval != 0
	t.CreatedAt, t.ExpiresAt = parseTime(created), parseTime(expires)
	t.UsedAt, t.RevokedAt = parseTimePtr(used), parseTimePtr(revoked)
	return t, nil
}

func (s *Store) ListEnrollmentTokens(ctx context.Context) ([]EnrollmentToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+tokenCols+` FROM enrollment_tokens ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentToken
	for rows.Next() {
		t, err := scanEnrollmentToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetEnrollmentToken(ctx context.Context, id int64) (EnrollmentToken, error) {
	t, err := scanEnrollmentToken(s.db.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM enrollment_tokens WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

func (s *Store) RevokeEnrollmentToken(ctx context.Context, id int64, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE enrollment_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, nowText(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RedeemApprovalLink validates an approval-required link and consumes one use.
func (s *Store) RedeemApprovalLink(ctx context.Context, tokenHash string, now time.Time) (EnrollmentToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EnrollmentToken{}, err
	}
	defer tx.Rollback()
	t, err := scanEnrollmentToken(tx.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM enrollment_tokens WHERE token_hash = ?`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return EnrollmentToken{}, ErrTokenInvalid
	}
	if err != nil {
		return EnrollmentToken{}, err
	}
	if t.RevokedAt != nil || t.Expired(now) {
		return EnrollmentToken{}, ErrTokenInvalid
	}
	if !t.RequiresApproval {
		return EnrollmentToken{}, ErrTokenInvalid
	}
	if t.MaxUses > 0 && t.Uses >= t.MaxUses {
		return EnrollmentToken{}, ErrTokenUsed
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET uses = uses + 1, used_at = ? WHERE id = ?`, nowText(now), t.ID); err != nil {
		return EnrollmentToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return EnrollmentToken{}, err
	}
	t.Uses++
	t.UsedAt = &now
	return t, nil
}

// --- enrollments ---

type Enrollment struct {
	ID          string
	MachineID   string
	MachineName string
	InstallID   string
	Version     string
	OS          string
	PackageType string
	PayloadJSON string
	PublicBase  string
	TokenID     int64
	Status      string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	ApprovedAt  *time.Time
	RejectedAt  *time.Time
}

const enrollCols = `id, machine_id, machine_name, install_id, version, os, package_type, payload_json, public_base, token_id, status, created_at, expires_at, approved_at, rejected_at`

func scanEnrollment(sc interface{ Scan(...any) error }) (Enrollment, error) {
	var e Enrollment
	var created, expires string
	var approved, rejected sql.NullString
	err := sc.Scan(&e.ID, &e.MachineID, &e.MachineName, &e.InstallID, &e.Version, &e.OS, &e.PackageType, &e.PayloadJSON, &e.PublicBase, &e.TokenID, &e.Status, &created, &expires, &approved, &rejected)
	if err != nil {
		return e, err
	}
	e.CreatedAt, e.ExpiresAt = parseTime(created), parseTime(expires)
	e.ApprovedAt, e.RejectedAt = parseTimePtr(approved), parseTimePtr(rejected)
	return e, nil
}

func (s *Store) CreatePendingEnrollment(ctx context.Context, e Enrollment, claimHash, statusHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A retried registration replaces the previous pending code for this
	// machine, so only the newest claim/status links remain valid.
	if _, err := tx.ExecContext(ctx, `UPDATE enrollments SET status = ? WHERE machine_id = ? AND status = ?`, enrollExpired, e.MachineID, enrollPending); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO enrollments(id, machine_id, machine_name, install_id, version, os, package_type, payload_json, public_base, token_id, claim_hash, status_hash, status, created_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.MachineID, e.MachineName, e.InstallID, e.Version, e.OS, e.PackageType, e.PayloadJSON, e.PublicBase, e.TokenID, claimHash, statusHash, enrollPending, nowText(e.CreatedAt), nowText(e.ExpiresAt)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) EnrollmentByClaimHash(ctx context.Context, hash string) (Enrollment, error) {
	e, err := scanEnrollment(s.db.QueryRowContext(ctx, `SELECT `+enrollCols+` FROM enrollments WHERE claim_hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

func (s *Store) EnrollmentByStatusHash(ctx context.Context, hash string) (Enrollment, error) {
	e, err := scanEnrollment(s.db.QueryRowContext(ctx, `SELECT `+enrollCols+` FROM enrollments WHERE status_hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

func (s *Store) EnrollmentByID(ctx context.Context, id string) (Enrollment, error) {
	e, err := scanEnrollment(s.db.QueryRowContext(ctx, `SELECT `+enrollCols+` FROM enrollments WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

// PendingEnrollments returns unexpired pending enrollments.
func (s *Store) PendingEnrollments(ctx context.Context, now time.Time) ([]Enrollment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+enrollCols+` FROM enrollments WHERE status = ? AND expires_at > ? ORDER BY created_at DESC`, enrollPending, nowText(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Enrollment
	for rows.Next() {
		e, err := scanEnrollment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ApproveEnrollment atomically activates the pending enrollment, replacing any
// active machine that reported the same machine id. It returns the new machine.
func (s *Store) ApproveEnrollment(ctx context.Context, enrollmentID, machineID, tokenID string, now time.Time) (Machine, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Machine{}, err
	}
	defer tx.Rollback()
	e, err := scanEnrollment(tx.QueryRowContext(ctx, `SELECT `+enrollCols+` FROM enrollments WHERE id = ?`, enrollmentID))
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	if err != nil {
		return Machine{}, err
	}
	if e.Status != enrollPending {
		return Machine{}, ErrEnrollState
	}
	if !e.ExpiresAt.After(now) {
		_, _ = tx.ExecContext(ctx, `UPDATE enrollments SET status = ? WHERE id = ?`, enrollExpired, e.ID)
		_ = tx.Commit()
		return Machine{}, ErrEnrollExpired
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollments SET status = ?, approved_at = ? WHERE id = ?`, enrollApproved, nowText(now), e.ID); err != nil {
		return Machine{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE machines SET status = ?, last_error = ?, token_id = ? WHERE reported_machine_id = ? AND status = ?`, StatusRevoked, "Replaced by a new enrollment", newRandomID(8), e.MachineID, StatusActive); err != nil {
		return Machine{}, err
	}
	meta, _ := json.Marshal(map[string]string{})
	if _, err := tx.ExecContext(ctx, `INSERT INTO machines(id, reported_machine_id, machine_name, install_id, version, os, package_type, status, token_id, metadata_json, created_at, approved_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		machineID, e.MachineID, e.MachineName, e.InstallID, e.Version, e.OS, e.PackageType, StatusActive, tokenID, string(meta), nowText(e.CreatedAt), nowText(now)); err != nil {
		return Machine{}, err
	}
	if e.TokenID > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_config_assignments(config_id, machine_id, created_at) SELECT config_id, ?, ? FROM link_backup_configs WHERE token_id = ?`, machineID, nowText(now), e.TokenID); err != nil {
			return Machine{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Machine{}, err
	}
	return Machine{
		ID: machineID, ReportedMachineID: e.MachineID, MachineName: e.MachineName, OrganizationID: DefaultOrganizationID, InstallID: e.InstallID,
		Version: e.Version, OS: e.OS, PackageType: e.PackageType, Status: StatusActive, TokenID: tokenID,
		Metadata: map[string]string{}, CreatedAt: e.CreatedAt, ApprovedAt: now.UTC(),
	}, nil
}

func (s *Store) RejectEnrollment(ctx context.Context, enrollmentID string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE enrollments SET status = ?, rejected_at = ? WHERE id = ? AND status = ?`, enrollRejected, nowText(now), enrollmentID, enrollPending)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrEnrollState
	}
	return nil
}

// EnrollWithToken consumes a single-use token and activates a machine. The
// same token and reported machine id may retry within one hour of first use,
// which makes a lost registration response harmless. In that replay window the
// existing machine (same token id) is returned unchanged.
func (s *Store) EnrollWithToken(ctx context.Context, tokenHash string, e Enrollment, machineID, tokenID string, now time.Time) (Machine, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Machine{}, err
	}
	defer tx.Rollback()
	tok, err := scanEnrollmentToken(tx.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM enrollment_tokens WHERE token_hash = ?`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrTokenInvalid
	}
	if err != nil {
		return Machine{}, err
	}
	if tok.RevokedAt != nil || tok.Expired(now) {
		return Machine{}, ErrTokenInvalid
	}
	if tok.RequiresApproval {
		return Machine{}, ErrTokenApprovalRequired
	}
	// Replays for the most recently enrolled machine on this link are
	// idempotent for one hour, covering a lost registration response.
	if tok.UsedAt != nil && tok.UsedBy != "" && strings.EqualFold(tok.UsedReported, e.MachineID) && now.Sub(*tok.UsedAt) <= time.Hour {
		m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE id = ? AND status = ?`, tok.UsedBy, StatusActive))
		if err == nil {
			if err := tx.Commit(); err != nil {
				return Machine{}, err
			}
			return m, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return Machine{}, err
		}
	}
	if tok.MaxUses > 0 && tok.Uses >= tok.MaxUses {
		return Machine{}, ErrTokenUsed
	}
	if _, err := tx.ExecContext(ctx, `UPDATE machines SET status = ?, last_error = ?, token_id = ? WHERE reported_machine_id = ? AND status = ?`, StatusRevoked, "Replaced by a new enrollment", newRandomID(8), e.MachineID, StatusActive); err != nil {
		return Machine{}, err
	}
	meta, _ := json.Marshal(map[string]string{})
	if _, err := tx.ExecContext(ctx, `INSERT INTO machines(id, reported_machine_id, machine_name, install_id, version, os, package_type, status, token_id, metadata_json, created_at, approved_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		machineID, e.MachineID, e.MachineName, e.InstallID, e.Version, e.OS, e.PackageType, StatusActive, tokenID, string(meta), nowText(now), nowText(now)); err != nil {
		return Machine{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_config_assignments(config_id, machine_id, created_at) SELECT config_id, ?, ? FROM link_backup_configs WHERE token_id = ?`, machineID, nowText(now), tok.ID); err != nil {
		return Machine{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET uses = uses + 1, used_at = ?, used_by_machine = ?, used_reported_id = ? WHERE id = ?`, nowText(now), machineID, e.MachineID, tok.ID); err != nil {
		return Machine{}, err
	}
	if err := tx.Commit(); err != nil {
		return Machine{}, err
	}
	return Machine{
		ID: machineID, ReportedMachineID: e.MachineID, MachineName: e.MachineName, OrganizationID: DefaultOrganizationID, InstallID: e.InstallID,
		Version: e.Version, OS: e.OS, PackageType: e.PackageType, Status: StatusActive, TokenID: tokenID,
		Metadata: map[string]string{}, CreatedAt: now.UTC(), ApprovedAt: now.UTC(),
	}, nil
}

// --- machines ---

type Machine struct {
	ID                   string
	ReportedMachineID    string
	MachineName          string
	Alias                string
	Notes                string
	GroupName            string
	OrganizationID       string
	Tags                 []string
	InstallID            string
	Version              string
	OS                   string
	PackageType          string
	Status               string
	TokenID              string
	Metadata             map[string]string
	CreatedAt            time.Time
	ApprovedAt           time.Time
	LastConnectedAt      *time.Time
	LastSeenAt           *time.Time
	LastDisconnectedAt   *time.Time
	LastError            string
	SettingsVersion      int64
	SettingsAckedVersion *int64
	SettingsAckedAt      *time.Time
	ReportingState       string
	SettingsError        string
}

const machineCols = `id, reported_machine_id, machine_name, alias, notes, group_name, organization_id, install_id, version, os, package_type, status, token_id, metadata_json, created_at, approved_at, last_connected_at, last_seen_at, last_disconnected_at, last_error, settings_version, settings_acked_version, settings_acked_at, reporting_state, settings_error`

func scanMachine(sc interface{ Scan(...any) error }) (Machine, error) {
	var m Machine
	var meta, created, approved string
	var connected, seen, disconnected, ackedAt sql.NullString
	var acked sql.NullInt64
	err := sc.Scan(&m.ID, &m.ReportedMachineID, &m.MachineName, &m.Alias, &m.Notes, &m.GroupName, &m.OrganizationID, &m.InstallID, &m.Version, &m.OS, &m.PackageType, &m.Status, &m.TokenID, &meta, &created, &approved, &connected, &seen, &disconnected, &m.LastError, &m.SettingsVersion, &acked, &ackedAt, &m.ReportingState, &m.SettingsError)
	if err != nil {
		return m, err
	}
	m.Metadata = map[string]string{}
	_ = json.Unmarshal([]byte(meta), &m.Metadata)
	m.CreatedAt, m.ApprovedAt = parseTime(created), parseTime(approved)
	m.LastConnectedAt, m.LastSeenAt, m.LastDisconnectedAt = parseTimePtr(connected), parseTimePtr(seen), parseTimePtr(disconnected)
	if acked.Valid {
		v := acked.Int64
		m.SettingsAckedVersion = &v
	}
	m.SettingsAckedAt = parseTimePtr(ackedAt)
	return m, nil
}

func (s *Store) GetMachine(ctx context.Context, id string) (Machine, error) {
	m, err := scanMachine(s.db.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotFound
	}
	if err == nil {
		m.Tags, err = s.machineTags(ctx, m.ID)
	}
	return m, err
}

func (s *Store) ListMachines(ctx context.Context) ([]Machine, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+machineCols+` FROM machines ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, COALESCE(last_seen_at, approved_at) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Machine
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Tags, err = s.machineTags(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) machineTags(ctx context.Context, machineID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tag FROM machine_tags WHERE machine_id = ? ORDER BY tag`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tags []string
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		tags = append(tags, tag)
	}
	return tags, rows.Err()
}

// SetMachineProfile updates console-managed labels and notes. It never changes
// the identity reported by the agent.
func (s *Store) SetMachineProfile(ctx context.Context, id, alias, notes, groupName string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE machines SET alias = ?, notes = ?, group_name = ? WHERE id = ?`, alias, notes, groupName, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetMachineTags replaces all tags for a machine. Tags are lower-case labels
// without a leading hash so filtering stays unambiguous.
func (s *Store) SetMachineTags(ctx context.Context, id string, tags []string) error {
	if _, err := s.GetMachine(ctx, id); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM machine_tags WHERE machine_id = ?`, id); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, raw := range tags {
		tag := normalizeTag(raw)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO machine_tags(machine_id, tag) VALUES(?, ?)`, id, tag); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func normalizeTag(raw string) string {
	tag := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "#")))
	tag = strings.Join(strings.Fields(tag), "-")
	tag = clipRunes(tag, 32)
	return tag
}

func (m Machine) DisplayName() string {
	if strings.TrimSpace(m.Alias) != "" {
		return strings.TrimSpace(m.Alias)
	}
	return m.MachineName
}

func (s *Store) RevokeMachine(ctx context.Context, id, reason string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE machines SET status = ?, last_error = ?, token_id = ? WHERE id = ? AND status <> ?`, StatusRevoked, reason, newRandomID(8), id, StatusRevoked)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.GetMachine(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// DeleteMachine removes a machine, its reports, alerts and console-side
// configuration. Duplicati's own backup data is never touched.
func (s *Store) DeleteMachine(ctx context.Context, id string) error {
	_ = s.ResolveCasesForMachine(ctx, id, "Expired", "Machine removed", "The machine was removed from the console.", time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM alert_deliveries WHERE alert_id IN (SELECT id FROM alerts WHERE machine_id = ?)`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM alerts WHERE machine_id = ?`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM machines WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func (s *Store) TouchMachineSeen(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE machines SET last_seen_at = ? WHERE id = ? AND status = ?`, nowText(now), id, StatusActive)
	return err
}

func (s *Store) MachineConnected(ctx context.Context, id string, metadata map[string]string, now time.Time) error {
	meta, _ := json.Marshal(metadata)
	res, err := s.db.ExecContext(ctx, `UPDATE machines SET last_connected_at = ?, last_seen_at = ?, last_error = '', metadata_json = ? WHERE id = ? AND status = ?`, nowText(now), nowText(now), string(meta), id, StatusActive)
	if err != nil {
		return err
	}
	// A machine revoked between token verification and registration must not
	// become the hub's current connection.
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) MachineDisconnected(ctx context.Context, id string, now time.Time, reason string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE machines SET last_disconnected_at = ?, last_seen_at = ?, last_error = CASE WHEN ? = '' THEN last_error ELSE ? END WHERE id = ? AND status = ?`, nowText(now), nowText(now), reason, reason, id, StatusActive)
	return err
}

// PauseMachineReporting records that automatic reporting setup must wait for
// an administrator. A previously confirmed machine stays confirmed.
func (s *Store) PauseMachineReporting(ctx context.Context, id, reason string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE machines SET reporting_state = 'paused', settings_error = ? WHERE id = ? AND status = ? AND reporting_state <> 'confirmed'`, clipRunes(reason, 500), id, StatusActive)
	return err
}

// ConfirmMachineReporting allows reporting settings to be pushed to a machine
// whose existing callbacks belonged to another console.
func (s *Store) ConfirmMachineReporting(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE machines SET reporting_state = 'confirmed', settings_error = '' WHERE id = ? AND status = ?`, id, StatusActive)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) MachineSettingsSent(ctx context.Context, id string, version int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE machines SET settings_version = ?, settings_error = '' WHERE id = ? AND status = ?`, version, id, StatusActive)
	return err
}

func (s *Store) MachineSettingsAck(ctx context.Context, id string, version int64, ok bool, errMsg string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE machines SET settings_acked_version = CASE WHEN settings_acked_version IS NULL OR settings_acked_version <= ? THEN ? ELSE settings_acked_version END, settings_acked_at = CASE WHEN settings_acked_version IS NULL OR settings_acked_version <= ? THEN ? ELSE settings_acked_at END, settings_error = ? WHERE id = ? AND status = ?`,
		version, version, version, nowText(now), func() string {
			if !ok {
				if errMsg == "" {
					errMsg = "Client rejected settings"
				}
				return errMsg
			}
			return ""
		}(), id, StatusActive)
	return err
}

// --- events ---

type Event struct {
	ID        int64
	Time      time.Time
	Level     string
	Category  string
	MachineID string
	Message   string
}

func (s *Store) AddEvent(ctx context.Context, level, category, machineID, message string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO events(ts, level, category, machine_id, message) VALUES(?, ?, ?, ?, ?)`, nowText(now), level, category, machineID, message)
	return err
}

type EventFilter struct {
	Level      string
	Category   string
	MachineID  string
	MachineIDs []string
	Query      string
	Limit      int
}

func (s *Store) ListEvents(ctx context.Context, f EventFilter) ([]Event, error) {
	var where []string
	var args []any
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		where = append(where, "(message LIKE ? OR category LIKE ? OR machine_id LIKE ?)")
		args = append(args, like, like, like)
	}
	if f.Level != "" {
		where = append(where, "level = ?")
		args = append(args, f.Level)
	}
	if f.Category != "" {
		where = append(where, "category = ?")
		args = append(args, f.Category)
	}
	if f.MachineID != "" {
		where = append(where, "machine_id = ?")
		args = append(args, f.MachineID)
	}
	if len(f.MachineIDs) > 0 {
		marks := make([]string, len(f.MachineIDs))
		for i, id := range f.MachineIDs {
			marks[i] = "?"
			args = append(args, id)
		}
		where = append(where, "machine_id IN ("+strings.Join(marks, ",")+")")
	}
	q := `SELECT id, ts, level, category, machine_id, message FROM events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q += " ORDER BY ts DESC, id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ts string
		if err := rows.Scan(&e.ID, &ts, &e.Level, &e.Category, &e.MachineID, &e.Message); err != nil {
			return nil, err
		}
		e.Time = parseTime(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Prune removes old runs and events, expires pending enrollments and old
// tokens, marks abandoned running jobs interrupted, and deletes expired
// sessions. retentionDays <= 0 keeps history indefinitely.
func (s *Store) Prune(ctx context.Context, now time.Time, retentionDays int) error {
	stale := now.Add(-15 * time.Minute)
	if _, err := s.db.ExecContext(ctx, `UPDATE runs SET status = ?, ended_at = COALESCE(ended_at, updated_at), updated_at = ? WHERE status = ? AND updated_at < ?`, RunInterrupted, nowText(now), RunRunning, nowText(stale)); err != nil {
		return err
	}
	if retentionDays > 0 {
		cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
		if _, err := s.db.ExecContext(ctx, `DELETE FROM runs WHERE COALESCE(ended_at, started_at) < ?`, nowText(cutoff)); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE ts < ?`, nowText(cutoff)); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM restore_tests WHERE ended_at < ?`, nowText(cutoff)); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE enrollments SET status = ? WHERE status = ? AND expires_at <= ?`, enrollExpired, enrollPending, nowText(now)); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM enrollments WHERE status <> ? AND COALESCE(approved_at, rejected_at, expires_at) < ?`, enrollPending, nowText(now.Add(-7*24*time.Hour))); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM enrollment_tokens WHERE (used_at IS NOT NULL AND used_at < ?) OR (used_at IS NULL AND expires_at < ?)`, nowText(now.Add(-24*time.Hour)), nowText(now.Add(-7*24*time.Hour))); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, nowText(now)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_sessions WHERE expires_at <= ?`, nowText(now))
	return err
}

// random helpers

func newRandomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

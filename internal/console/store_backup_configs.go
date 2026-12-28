package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	ConfigDraft     = "draft"
	ConfigSubmitted = "submitted"
	ConfigArchived  = "archived"
)

type BackupConfigFilter struct {
	Order      int64  `json:"Order"`
	Include    bool   `json:"Include"`
	Expression string `json:"Expression"`
}

type BackupConfig struct {
	ID             int64
	Name           string
	Description    string
	TargetURL      string // encrypted at rest
	Sources        []string
	Filters        []BackupConfigFilter
	Settings       string // encrypted JSON [{Name,Value}]
	Passphrase     string // encrypted at rest
	AutoPassphrase bool
	ScheduleTime   string
	ScheduleRepeat string
	ScheduleRule   string
	Status         string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

func (c BackupConfig) Submitted() bool { return c.Status == ConfigSubmitted }

const backupConfigCols = `id, name, description, target_url_encrypted, sources_json, filters_json, settings_encrypted, passphrase_encrypted, auto_passphrase, schedule_time, schedule_repeat, schedule_rule, status, created_at, updated_at`

func scanBackupConfig(sc interface{ Scan(...any) error }) (BackupConfig, error) {
	var c BackupConfig
	var auto int
	var sources, filters, created, updated string
	err := sc.Scan(&c.ID, &c.Name, &c.Description, &c.TargetURL, &sources, &filters, &c.Settings, &c.Passphrase, &auto, &c.ScheduleTime, &c.ScheduleRepeat, &c.ScheduleRule, &c.Status, &created, &updated)
	if err != nil {
		return c, err
	}
	_ = json.Unmarshal([]byte(sources), &c.Sources)
	_ = json.Unmarshal([]byte(filters), &c.Filters)
	if c.Sources == nil {
		c.Sources = []string{}
	}
	if c.Filters == nil {
		c.Filters = []BackupConfigFilter{}
	}
	c.AutoPassphrase = auto != 0
	c.CreatedAt, c.UpdatedAt = parseTime(created), parseTime(updated)
	return c, nil
}

func (s *Store) ListBackupConfigs(ctx context.Context, includeArchived bool) ([]BackupConfig, error) {
	q := `SELECT ` + backupConfigCols + ` FROM backup_configs`
	if !includeArchived {
		q += ` WHERE status <> 'archived'`
	}
	q += ` ORDER BY CASE status WHEN 'submitted' THEN 0 WHEN 'draft' THEN 1 ELSE 2 END, name COLLATE NOCASE`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupConfig
	for rows.Next() {
		c, err := scanBackupConfig(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetBackupConfig(ctx context.Context, id int64) (BackupConfig, error) {
	c, err := scanBackupConfig(s.db.QueryRowContext(ctx, `SELECT `+backupConfigCols+` FROM backup_configs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

func (s *Store) CreateBackupConfig(ctx context.Context, c BackupConfig, now time.Time) (BackupConfig, error) {
	sources, _ := json.Marshal(nonNil(c.Sources))
	filters, _ := json.Marshal(nonNilFilters(c.Filters))
	auto := 0
	if c.AutoPassphrase {
		auto = 1
	}
	if c.Status == "" {
		c.Status = ConfigDraft
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO backup_configs(name, description, target_url_encrypted, sources_json, filters_json, settings_encrypted, passphrase_encrypted, auto_passphrase, schedule_time, schedule_repeat, schedule_rule, status, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Name, c.Description, c.TargetURL, string(sources), string(filters), c.Settings, c.Passphrase, auto, c.ScheduleTime, c.ScheduleRepeat, c.ScheduleRule, c.Status, nowText(now), nowText(now))
	if err != nil {
		return BackupConfig{}, err
	}
	c.ID, _ = res.LastInsertId()
	c.CreatedAt, c.UpdatedAt = now.UTC(), now.UTC()
	return c, nil
}

func nonNilFilters(f []BackupConfigFilter) []BackupConfigFilter {
	if f == nil {
		return []BackupConfigFilter{}
	}
	return f
}

func (s *Store) UpdateBackupConfig(ctx context.Context, c BackupConfig, now time.Time) error {
	sources, _ := json.Marshal(nonNil(c.Sources))
	filters, _ := json.Marshal(nonNilFilters(c.Filters))
	auto := 0
	if c.AutoPassphrase {
		auto = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE backup_configs SET name = ?, description = ?, target_url_encrypted = ?, sources_json = ?, filters_json = ?, settings_encrypted = ?, passphrase_encrypted = ?, auto_passphrase = ?, schedule_time = ?, schedule_repeat = ?, schedule_rule = ?, updated_at = ? WHERE id = ? AND status <> ?`,
		c.Name, c.Description, c.TargetURL, string(sources), string(filters), c.Settings, c.Passphrase, auto, c.ScheduleTime, c.ScheduleRepeat, c.ScheduleRule, nowText(now), c.ID, ConfigArchived)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetBackupConfigStatus(ctx context.Context, id int64, status string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE backup_configs SET status = ?, updated_at = ? WHERE id = ? AND status <> ?`, status, nowText(now), id, ConfigArchived)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetConfigPassphrase(ctx context.Context, id int64, encrypted string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE backup_configs SET passphrase_encrypted = ?, updated_at = ? WHERE id = ? AND status <> ?`, encrypted, nowText(now), id, ConfigArchived)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ArchiveBackupConfig archives a configuration only when it is not assigned to
// any machine or link. The caller must unassign it first, matching the console.
func (s *Store) ArchiveBackupConfig(ctx context.Context, id int64, now time.Time) error {
	var machines, links int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_config_assignments WHERE config_id = ?`, id).Scan(&machines); err != nil {
		return err
	}
	// Only links that can still enroll block archiving, matching the console:
	// expired, revoked and exhausted links no longer use the configuration.
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM link_backup_configs l
		JOIN enrollment_tokens t ON t.id = l.token_id
		WHERE l.config_id = ? AND t.revoked_at IS NULL AND t.expires_at > ?
		AND (t.max_uses = 0 OR t.uses < t.max_uses)`, id, nowText(now)).Scan(&links); err != nil {
		return err
	}
	if machines > 0 || links > 0 {
		return errors.New("configuration is still assigned to machines or links")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE backup_configs SET status = ?, updated_at = ? WHERE id = ?`, ConfigArchived, nowText(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM backup_config_pushes WHERE config_id = ?`, id)
	return nil
}

func (s *Store) ConfigMachineIDs(ctx context.Context, configID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT machine_id FROM backup_config_assignments WHERE config_id = ? ORDER BY machine_id`, configID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) MachineConfigIDs(ctx context.Context, machineID string) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT config_id FROM backup_config_assignments WHERE machine_id = ? ORDER BY config_id`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) ConfigsForMachine(ctx context.Context, machineID string) ([]BackupConfig, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+prefixedCols("c", backupConfigCols)+` FROM backup_configs c
		JOIN backup_config_assignments a ON a.config_id = c.id WHERE a.machine_id = ? AND c.status = 'submitted' ORDER BY c.name COLLATE NOCASE`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupConfig
	for rows.Next() {
		c, err := scanBackupConfig(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func prefixedCols(alias, cols string) string {
	parts := strings.Split(cols, ",")
	for i, p := range parts {
		parts[i] = alias + "." + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}

func (s *Store) ReplaceMachineConfigAssignments(ctx context.Context, machineID string, configIDs []int64, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM backup_config_assignments WHERE machine_id = ?`, machineID); err != nil {
		return err
	}
	for _, id := range configIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_config_assignments(config_id, machine_id, created_at) VALUES(?, ?, ?)`, id, machineID, nowText(now)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM backup_config_pushes WHERE machine_id = ? AND config_id NOT IN (SELECT config_id FROM backup_config_assignments WHERE machine_id = ?)`, machineID, machineID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ReplaceLinkConfigs(ctx context.Context, tokenID int64, configIDs []int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM link_backup_configs WHERE token_id = ?`, tokenID); err != nil {
		return err
	}
	for _, id := range configIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO link_backup_configs(token_id, config_id) VALUES(?, ?)`, tokenID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) LinkConfigIDs(ctx context.Context, tokenID int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT config_id FROM link_backup_configs WHERE token_id = ? ORDER BY config_id`, tokenID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// --- machine variables ---

type MachineVariable struct {
	MachineID string
	Name      string
	Value     string // encrypted at rest
	Secret    bool
	UpdatedAt time.Time
}

func (s *Store) ListMachineVariables(ctx context.Context, machineID string) ([]MachineVariable, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT machine_id, name, value_encrypted, is_secret, updated_at FROM machine_variables WHERE machine_id = ? ORDER BY name`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MachineVariable
	for rows.Next() {
		var v MachineVariable
		var secret int
		var updated string
		if err := rows.Scan(&v.MachineID, &v.Name, &v.Value, &secret, &updated); err != nil {
			return nil, err
		}
		v.Secret = secret != 0
		v.UpdatedAt = parseTime(updated)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) SetMachineVariable(ctx context.Context, v MachineVariable, now time.Time) error {
	secret := 0
	if v.Secret {
		secret = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO machine_variables(machine_id, name, value_encrypted, is_secret, updated_at) VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(machine_id, name) DO UPDATE SET value_encrypted = excluded.value_encrypted, is_secret = excluded.is_secret, updated_at = excluded.updated_at`,
		v.MachineID, v.Name, v.Value, secret, nowText(now))
	return err
}

func (s *Store) DeleteMachineVariable(ctx context.Context, machineID, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM machine_variables WHERE machine_id = ? AND name = ?`, machineID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetMachineVariable(ctx context.Context, machineID, name string) (MachineVariable, error) {
	var v MachineVariable
	var secret int
	var updated string
	err := s.db.QueryRowContext(ctx, `SELECT machine_id, name, value_encrypted, is_secret, updated_at FROM machine_variables WHERE machine_id = ? AND name = ?`, machineID, name).
		Scan(&v.MachineID, &v.Name, &v.Value, &secret, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	if err != nil {
		return v, err
	}
	v.Secret = secret != 0
	v.UpdatedAt = parseTime(updated)
	return v, nil
}

// --- last pushed configuration payloads ---

func (s *Store) SaveConfigPush(ctx context.Context, machineID string, configID int64, payloadEncrypted string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO backup_config_pushes(machine_id, config_id, payload_encrypted, pushed_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(machine_id, config_id) DO UPDATE SET payload_encrypted = excluded.payload_encrypted, pushed_at = excluded.pushed_at`,
		machineID, configID, payloadEncrypted, nowText(now))
	return err
}

func (s *Store) GetConfigPush(ctx context.Context, machineID string, configID int64) (string, error) {
	var payload string
	err := s.db.QueryRowContext(ctx, `SELECT payload_encrypted FROM backup_config_pushes WHERE machine_id = ? AND config_id = ?`, machineID, configID).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return payload, err
}

package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// MergeMachines moves all console-side data from source into target and
// removes the source machine record. Duplicati backup data is never touched.
func (s *Store) MergeMachines(ctx context.Context, sourceID, targetID string, now time.Time) error {
	if sourceID == "" || targetID == "" || sourceID == targetID {
		return errors.New("choose a different source and target machine")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var sourceName, targetName string
	if err := tx.QueryRowContext(ctx, `SELECT machine_name FROM machines WHERE id = ?`, sourceID).Scan(&sourceName); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT machine_name FROM machines WHERE id = ?`, targetID).Scan(&targetName); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	// Resolve open cases from the source machine and move the case history to
	// the target machine so case links keep working.
	rows, err := tx.QueryContext(ctx, `SELECT id, incident FROM alert_cases WHERE machine_id = ? AND status <> ?`, sourceID, CaseResolved)
	if err != nil {
		return err
	}
	type openCase struct{ id, incident int64 }
	var openCases []openCase
	for rows.Next() {
		var oc openCase
		if err := rows.Scan(&oc.id, &oc.incident); err != nil {
			rows.Close()
			return err
		}
		openCases = append(openCases, oc)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, oc := range openCases {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET status = ?, resolved_at = ?, resolved_reason = ?, updated_at = ? WHERE id = ?`, CaseResolved, nowText(now), "Expired", nowText(now), oc.id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, '', ?)`,
			oc.id, nowText(now), caseResolvedKind, oc.incident, "machine merge", "Expired — source machine merged into "+targetName); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET machine_id = ?, machine_name = ? WHERE machine_id = ?`, targetID, targetName, sourceID); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE runs SET machine_id = ? WHERE machine_id = ?`,
		`UPDATE events SET machine_id = ? WHERE machine_id = ?`,
		`UPDATE restore_tests SET machine_id = ? WHERE machine_id = ?`,
		`UPDATE alerts SET machine_id = ? WHERE machine_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, targetID, sourceID); err != nil {
			return err
		}
	}
	// Machine grants and API-key scopes are plain machine ids/JSON, so move
	// them explicitly and deduplicate before the source row is deleted.
	for _, q := range []string{
		`INSERT OR IGNORE INTO user_grants(user_id, scope, value) SELECT user_id, 'machine', ? FROM user_grants WHERE scope = 'machine' AND value = ?`,
		`INSERT OR IGNORE INTO team_grants(team_id, scope, value) SELECT team_id, 'machine', ? FROM team_grants WHERE scope = 'machine' AND value = ?`,
		`INSERT OR IGNORE INTO user_backup_grants(user_id, machine_id, backup_id) SELECT user_id, ?, backup_id FROM user_backup_grants WHERE machine_id = ?`,
		`INSERT OR IGNORE INTO team_backup_grants(team_id, machine_id, backup_id) SELECT team_id, ?, backup_id FROM team_backup_grants WHERE machine_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, targetID, sourceID); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`DELETE FROM user_grants WHERE scope = 'machine' AND value = ?`,
		`DELETE FROM team_grants WHERE scope = 'machine' AND value = ?`,
		`DELETE FROM user_backup_grants WHERE machine_id = ?`,
		`DELETE FROM team_backup_grants WHERE machine_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, sourceID); err != nil {
			return err
		}
	}
	keyRows, err := tx.QueryContext(ctx, `SELECT id, machines_json FROM api_keys`)
	if err != nil {
		return err
	}
	type keyScope struct {
		id       int64
		machines []string
	}
	var keyScopes []keyScope
	for keyRows.Next() {
		var id int64
		var raw string
		if err := keyRows.Scan(&id, &raw); err != nil {
			keyRows.Close()
			return err
		}
		var machines []string
		if err := json.Unmarshal([]byte(raw), &machines); err != nil {
			keyRows.Close()
			return err
		}
		seen := map[string]bool{}
		var updated []string
		changed := false
		for _, machineID := range machines {
			if machineID == sourceID {
				machineID = targetID
				changed = true
			}
			if seen[machineID] {
				changed = true
				continue
			}
			seen[machineID] = true
			updated = append(updated, machineID)
		}
		if changed {
			keyScopes = append(keyScopes, keyScope{id: id, machines: nonNil(updated)})
		}
	}
	if err := keyRows.Close(); err != nil {
		return err
	}
	for _, ks := range keyScopes {
		raw, err := json.Marshal(ks.machines)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE api_keys SET machines_json = ? WHERE id = ?`, string(raw), ks.id); err != nil {
			return err
		}
	}
	// Merge tags, job rules, machine rules, variables and config assignments
	// where the target does not already have an entry for the same key.
	for _, q := range []string{
		`INSERT OR IGNORE INTO machine_tags(machine_id, tag) SELECT ?, tag FROM machine_tags WHERE machine_id = ?`,
		`INSERT OR IGNORE INTO job_rules(machine_id, backup_id, backup_name, notify_mode, email_to, ntfy_topic, modified_files_threshold, duration_alert_percent, schedule_minutes, tolerance_minutes, schedule_days, schedule_time, updated_at)
			SELECT ?, backup_id, backup_name, notify_mode, email_to, ntfy_topic, modified_files_threshold, duration_alert_percent, schedule_minutes, tolerance_minutes, schedule_days, schedule_time, updated_at FROM job_rules WHERE machine_id = ?`,
		`INSERT OR IGNORE INTO machine_notify_rules(machine_id, notify_level, email_to, ntfy_topic, updated_at)
			SELECT ?, notify_level, email_to, ntfy_topic, updated_at FROM machine_notify_rules WHERE machine_id = ?`,
		`INSERT OR IGNORE INTO machine_variables(machine_id, name, value_encrypted, is_secret, updated_at)
			SELECT ?, name, value_encrypted, is_secret, updated_at FROM machine_variables WHERE machine_id = ?`,
		`INSERT OR IGNORE INTO backup_config_assignments(config_id, machine_id, created_at)
			SELECT config_id, ?, created_at FROM backup_config_assignments WHERE machine_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, targetID, sourceID); err != nil {
			return err
		}
	}
	var targetConn, sourceConn int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM connectors WHERE machine_id = ?`, targetID).Scan(&targetConn); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM connectors WHERE machine_id = ?`, sourceID).Scan(&sourceConn); err != nil {
		return err
	}
	if sourceConn > 0 {
		if targetConn > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM connectors WHERE machine_id = ?`, sourceID); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `UPDATE connectors SET machine_id = ? WHERE machine_id = ?`, targetID, sourceID); err != nil {
				return err
			}
		}
	}
	// Remove source-only child rows and the source machine itself.
	for _, q := range []string{
		`DELETE FROM job_rules WHERE machine_id = ?`,
		`DELETE FROM machine_notify_rules WHERE machine_id = ?`,
		`DELETE FROM machine_variables WHERE machine_id = ?`,
		`DELETE FROM backup_config_assignments WHERE machine_id = ?`,
		`DELETE FROM machine_tags WHERE machine_id = ?`,
		`DELETE FROM machines WHERE id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, sourceID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO events(ts, level, category, machine_id, message) VALUES(?, 'info', 'machine', ?, ?)`,
		nowText(now), targetID, "Merged machine "+sourceName+" into "+targetName); err != nil {
		return err
	}
	return tx.Commit()
}

package console

import (
	"context"
	"strings"
)

type BackupGrant struct {
	MachineID string `json:"machineId"`
	BackupID  string `json:"backupId"`
}

type backupGrantOption struct {
	Key         string
	MachineID   string
	MachineName string
	BackupID    string
	BackupName  string
	Label       string
}

func backupGrantKey(machineID, backupID string) string {
	return machineID + "\x00" + backupID
}

func backupGrantFormValue(g BackupGrant) string {
	return g.MachineID + "|" + g.BackupID
}

func parseBackupGrantForm(values []string) []BackupGrant {
	var out []BackupGrant
	seen := map[string]bool{}
	for _, raw := range values {
		machineID, backupID, ok := strings.Cut(strings.TrimSpace(raw), "|")
		machineID, backupID = strings.TrimSpace(machineID), strings.TrimSpace(backupID)
		if !ok || machineID == "" || backupID == "" {
			continue
		}
		key := backupGrantKey(machineID, backupID)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, BackupGrant{MachineID: machineID, BackupID: backupID})
	}
	return out
}

func (s *Store) ListUserBackupGrants(ctx context.Context, userID int64) ([]BackupGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT machine_id, backup_id FROM user_backup_grants WHERE user_id = ? ORDER BY machine_id, backup_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupGrant
	for rows.Next() {
		var g BackupGrant
		if err := rows.Scan(&g.MachineID, &g.BackupID); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) SetUserBackupGrants(ctx context.Context, userID int64, grants []BackupGrant) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_backup_grants WHERE user_id = ?`, userID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, g := range grants {
		key := backupGrantKey(g.MachineID, g.BackupID)
		if strings.TrimSpace(g.MachineID) == "" || strings.TrimSpace(g.BackupID) == "" || seen[key] {
			continue
		}
		seen[key] = true
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_backup_grants(user_id, machine_id, backup_id) SELECT ?, id, ? FROM machines WHERE id = ?`, userID, g.BackupID, g.MachineID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListTeamBackupGrants(ctx context.Context, teamID int64) ([]BackupGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT machine_id, backup_id FROM team_backup_grants WHERE team_id = ? ORDER BY machine_id, backup_id`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupGrant
	for rows.Next() {
		var g BackupGrant
		if err := rows.Scan(&g.MachineID, &g.BackupID); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) SetTeamBackupGrants(ctx context.Context, teamID int64, grants []BackupGrant) error {
	if _, err := s.GetTeam(ctx, teamID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM team_backup_grants WHERE team_id = ?`, teamID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, g := range grants {
		key := backupGrantKey(g.MachineID, g.BackupID)
		if strings.TrimSpace(g.MachineID) == "" || strings.TrimSpace(g.BackupID) == "" || seen[key] {
			continue
		}
		seen[key] = true
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO team_backup_grants(team_id, machine_id, backup_id) SELECT ?, id, ? FROM machines WHERE id = ?`, teamID, g.BackupID, g.MachineID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListEffectiveUserBackupGrants(ctx context.Context, userID int64) ([]BackupGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT machine_id, backup_id FROM user_backup_grants WHERE user_id = ?
		UNION
		SELECT tbg.machine_id, tbg.backup_id FROM team_backup_grants tbg JOIN team_members tm ON tm.team_id = tbg.team_id WHERE tm.user_id = ?
		ORDER BY machine_id, backup_id`, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupGrant
	for rows.Next() {
		var g BackupGrant
		if err := rows.Scan(&g.MachineID, &g.BackupID); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Server) backupGrantOptions(ctx context.Context) []backupGrantOption {
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		return nil
	}
	var out []backupGrantOption
	for _, m := range machines {
		jobs, err := s.store.ListJobs(ctx, m.ID)
		if err != nil {
			continue
		}
		for _, job := range jobs {
			backupName := defaultString(job.BackupName, job.BackupID)
			g := BackupGrant{MachineID: m.ID, BackupID: job.BackupID}
			out = append(out, backupGrantOption{
				Key: backupGrantFormValue(g), MachineID: m.ID, MachineName: m.DisplayName(),
				BackupID: job.BackupID, BackupName: backupName,
				Label: m.DisplayName() + " · " + backupName,
			})
		}
	}
	return out
}

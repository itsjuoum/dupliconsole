package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrInviteInvalid = errors.New("invitation is invalid or already used")
	ErrInviteExpired = errors.New("invitation has expired")
)

type Invitation struct {
	ID           int64
	Email        string
	Username     string
	Role         string
	TokenPrefix  string
	Grants       []UserGrant
	BackupGrants []BackupGrant
	Teams        []int64
	CreatedBy    int64
	CreatedAt    time.Time
	ExpiresAt    time.Time
	AcceptedAt   *time.Time
	AcceptedBy   int64
	RevokedAt    *time.Time
}

func (i Invitation) Active(now time.Time) bool {
	return i.AcceptedAt == nil && i.RevokedAt == nil && i.ExpiresAt.After(now)
}

const invitationCols = `id, email, username, role, token_prefix, grants_json, backup_grants_json, teams_json, created_by, created_at, expires_at, accepted_at, accepted_by, revoked_at`

func scanInvitation(sc interface{ Scan(...any) error }) (Invitation, error) {
	var inv Invitation
	var grantsJSON, backupGrantsJSON, teamsJSON, created, expires string
	var accepted, revoked sql.NullString
	err := sc.Scan(&inv.ID, &inv.Email, &inv.Username, &inv.Role, &inv.TokenPrefix, &grantsJSON, &backupGrantsJSON, &teamsJSON,
		&inv.CreatedBy, &created, &expires, &accepted, &inv.AcceptedBy, &revoked)
	if err != nil {
		return inv, err
	}
	_ = json.Unmarshal([]byte(grantsJSON), &inv.Grants)
	_ = json.Unmarshal([]byte(backupGrantsJSON), &inv.BackupGrants)
	_ = json.Unmarshal([]byte(teamsJSON), &inv.Teams)
	inv.CreatedAt, inv.ExpiresAt = parseTime(created), parseTime(expires)
	inv.AcceptedAt, inv.RevokedAt = parseTimePtr(accepted), parseTimePtr(revoked)
	return inv, nil
}

func (s *Store) CreateInvitation(ctx context.Context, inv Invitation, tokenHash string, now time.Time) (Invitation, error) {
	if inv.Role == "" {
		inv.Role = RoleUser
	}
	inv.Role = normalizeRole(inv.Role)
	if inv.Username != "" && !usernamePattern.MatchString(inv.Username) {
		return Invitation{}, errors.New("invalid username")
	}
	grants, _ := json.Marshal(nonNilGrants(inv.Grants))
	backupGrants, _ := json.Marshal(nonNilBackupGrants(inv.BackupGrants))
	teams, _ := json.Marshal(nonNilInt64(inv.Teams))
	res, err := s.db.ExecContext(ctx, `INSERT INTO user_invitations(email, username, role, token_hash, token_prefix, grants_json, backup_grants_json, teams_json, created_by, created_at, expires_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inv.Email, inv.Username, inv.Role, tokenHash, inv.TokenPrefix, string(grants), string(backupGrants), string(teams), inv.CreatedBy, nowText(now), nowText(inv.ExpiresAt))
	if err != nil {
		return Invitation{}, err
	}
	inv.ID, _ = res.LastInsertId()
	inv.CreatedAt = now.UTC()
	return inv, nil
}

func nonNilGrants(in []UserGrant) []UserGrant {
	if in == nil {
		return []UserGrant{}
	}
	return in
}

func nonNilBackupGrants(in []BackupGrant) []BackupGrant {
	if in == nil {
		return []BackupGrant{}
	}
	return in
}

func nonNilInt64(in []int64) []int64 {
	if in == nil {
		return []int64{}
	}
	return in
}

func (s *Store) ListInvitations(ctx context.Context) ([]Invitation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+invitationCols+` FROM user_invitations ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Invitation
	for rows.Next() {
		inv, err := scanInvitation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *Store) InvitationByTokenHash(ctx context.Context, hash string) (Invitation, error) {
	inv, err := scanInvitation(s.db.QueryRowContext(ctx, `SELECT `+invitationCols+` FROM user_invitations WHERE token_hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return inv, ErrNotFound
	}
	return inv, err
}

func (s *Store) RevokeInvitation(ctx context.Context, id int64, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE user_invitations SET revoked_at = ? WHERE id = ? AND accepted_at IS NULL AND revoked_at IS NULL`, nowText(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AcceptInvitation creates the invited user, applies the invitation's direct
// grants and team memberships, and marks the invitation accepted atomically.
func (s *Store) AcceptInvitation(ctx context.Context, id int64, username, passwordHash string, now time.Time) (User, error) {
	username = strings.TrimSpace(username)
	if !usernamePattern.MatchString(username) {
		return User{}, errors.New("invalid username")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	inv, err := scanInvitation(tx.QueryRowContext(ctx, `SELECT `+invitationCols+` FROM user_invitations WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrInviteInvalid
	}
	if err != nil {
		return User{}, err
	}
	if inv.AcceptedAt != nil || inv.RevokedAt != nil {
		return User{}, ErrInviteInvalid
	}
	if !inv.ExpiresAt.After(now) {
		return User{}, ErrInviteExpired
	}
	role := normalizeRole(inv.Role)
	res, err := tx.ExecContext(ctx, `INSERT INTO users(username, email, password_hash, role, created_at) VALUES(?, ?, ?, ?, ?)`, username, strings.ToLower(strings.TrimSpace(inv.Email)), passwordHash, role, nowText(now))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return User{}, ErrUserTaken
		}
		return User{}, err
	}
	userID, _ := res.LastInsertId()
	for _, g := range inv.Grants {
		scope := strings.TrimSpace(g.Scope)
		value := strings.TrimSpace(g.Value)
		if (scope == "group" || scope == "machine") && value != "" {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_grants(user_id, scope, value) VALUES(?, ?, ?)`, userID, scope, value); err != nil {
				return User{}, err
			}
		}
	}
	for _, g := range inv.BackupGrants {
		if strings.TrimSpace(g.MachineID) == "" || strings.TrimSpace(g.BackupID) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_backup_grants(user_id, machine_id, backup_id) SELECT ?, id, ? FROM machines WHERE id = ?`, userID, g.BackupID, g.MachineID); err != nil {
			return User{}, err
		}
	}
	for _, teamID := range inv.Teams {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO team_members(team_id, user_id) SELECT id, ? FROM teams WHERE id = ?`, userID, teamID); err != nil {
			return User{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_invitations SET accepted_at = ?, accepted_by = ? WHERE id = ?`, nowText(now), userID, id); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return User{ID: userID, Username: username, Email: strings.ToLower(strings.TrimSpace(inv.Email)), Role: role, CreatedAt: now.UTC()}, nil
}

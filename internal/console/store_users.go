package console

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

var (
	ErrLastAdmin = errors.New("at least one active administrator is required")
	ErrUserTaken = errors.New("username is already in use")
)

type User struct {
	ID           int64
	Username     string
	Email        string
	PasswordHash string
	Role         string
	CreatedAt    time.Time
	DisabledAt   *time.Time
	LastLoginAt  *time.Time
}

func (u User) IsAdmin() bool { return u.Role == RoleAdmin }
func (u User) Active() bool  { return u.DisabledAt == nil }

const userCols = `id, username, email, password_hash, role, created_at, disabled_at, last_login_at`

func scanUser(sc interface{ Scan(...any) error }) (User, error) {
	var u User
	var created string
	var disabled, last sql.NullString
	err := sc.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role, &created, &disabled, &last)
	if err != nil {
		return u, err
	}
	u.CreatedAt, u.DisabledAt, u.LastLoginAt = parseTime(created), parseTimePtr(disabled), parseTimePtr(last)
	return u, nil
}

func (s *Store) HasAdmin(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ?`, RoleAdmin).Scan(&n)
	return n > 0, err
}

func (s *Store) CreateAdmin(ctx context.Context, passwordHash string, now time.Time) error {
	var admins int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ?`, RoleAdmin).Scan(&admins); err != nil {
		return err
	}
	if admins > 0 {
		return ErrAlreadySetup
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO users(username, password_hash, role, created_at) VALUES('admin', ?, ?, ?)`, passwordHash, RoleAdmin, nowText(now))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrAlreadySetup
		}
		return err
	}
	_ = s.DeleteSetting(ctx, "setup_token_hash")
	return nil
}

// --- sessions ---

type Session struct {
	IDHash    string
	UserID    int64
	Username  string
	Role      string
	CSRF      string
	ExpiresAt time.Time
}

func (sess Session) IsAdmin() bool { return sess.Role == RoleAdmin }

func (s *Store) CreateSession(ctx context.Context, idHash string, userID int64, csrf string, now, expires time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO user_sessions(id_hash, user_id, csrf, created_at, expires_at) VALUES(?, ?, ?, ?, ?)`, idHash, userID, csrf, nowText(now), nowText(expires))
	return err
}

func (s *Store) GetSession(ctx context.Context, idHash string, now time.Time) (Session, error) {
	var sess Session
	var exp string
	err := s.db.QueryRowContext(ctx, `SELECT s.id_hash, s.user_id, u.username, u.role, s.csrf, s.expires_at
		FROM user_sessions s JOIN users u ON u.id = s.user_id
		WHERE s.id_hash = ? AND u.disabled_at IS NULL`, idHash).
		Scan(&sess.IDHash, &sess.UserID, &sess.Username, &sess.Role, &sess.CSRF, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return sess, ErrNotFound
	}
	if err != nil {
		return sess, err
	}
	sess.ExpiresAt = parseTime(exp)
	if !sess.ExpiresAt.After(now) {
		_ = s.DeleteSession(ctx, idHash)
		return sess, ErrNotFound
	}
	return sess, nil
}

func (s *Store) DeleteSession(ctx context.Context, idHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_sessions WHERE id_hash = ?`, idHash)
	return err
}

func (s *Store) DeleteOtherSessions(ctx context.Context, keepHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_sessions WHERE id_hash <> ? AND user_id = (SELECT user_id FROM user_sessions WHERE id_hash = ?)`, keepHash, keepHash)
	return err
}

// --- users and grants ---

func (s *Store) GetUser(ctx context.Context, id int64) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username = ? COLLATE NOCASE`, strings.TrimSpace(username)))
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, username COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CreateUser(ctx context.Context, username, passwordHash, role string, now time.Time) (User, error) {
	username = strings.TrimSpace(username)
	role = normalizeRole(role)
	// SSO-linked accounts have no local password; store a non-matching marker.
	res, err := s.db.ExecContext(ctx, `INSERT INTO users(username, password_hash, role, created_at) VALUES(?, ?, ?, ?)`, username, passwordHash, role, nowText(now))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return User{}, ErrUserTaken
		}
		return User{}, err
	}
	id, _ := res.LastInsertId()
	return User{ID: id, Username: username, Role: role, CreatedAt: now.UTC()}, nil
}

func (s *Store) SetUserEmail(ctx context.Context, userID int64, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if len(email) > 254 {
		email = email[:254]
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET email = ? WHERE id = ?`, email, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func normalizeRole(role string) string {
	if strings.EqualFold(strings.TrimSpace(role), RoleAdmin) {
		return RoleAdmin
	}
	return RoleUser
}

func (s *Store) UpdateUserPassword(ctx context.Context, id int64, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetUserLastLogin(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, nowText(now), id)
	return err
}

// UpdateUser changes a user's role/disabled state. It refuses to remove the
// last active administrator or disable the current account.
func (s *Store) UpdateUser(ctx context.Context, id int64, role string, disabled bool, actingUserID int64) error {
	u, err := s.GetUser(ctx, id)
	if err != nil {
		return err
	}
	role = normalizeRole(role)
	if disabled && id == actingUserID {
		return errors.New("you cannot disable your own account")
	}
	if u.Role == RoleAdmin && (role != RoleAdmin || disabled) {
		var otherAdmins int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ? AND disabled_at IS NULL AND id <> ?`, RoleAdmin, id).Scan(&otherAdmins); err != nil {
			return err
		}
		if otherAdmins == 0 {
			return ErrLastAdmin
		}
	}
	var disabledAt any
	if disabled {
		disabledAt = nowText(time.Now().UTC())
	}
	_, err = s.db.ExecContext(ctx, `UPDATE users SET role = ?, disabled_at = ? WHERE id = ?`, role, disabledAt, id)
	if disabled {
		_ = s.DeleteUserSessions(ctx, id)
	}
	return err
}

func (s *Store) DeleteUser(ctx context.Context, id, actingUserID int64) error {
	if id == actingUserID {
		return errors.New("you cannot delete your own account")
	}
	u, err := s.GetUser(ctx, id)
	if err != nil {
		return err
	}
	if u.Role == RoleAdmin {
		var otherAdmins int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ? AND disabled_at IS NULL AND id <> ?`, RoleAdmin, id).Scan(&otherAdmins); err != nil {
			return err
		}
		if otherAdmins == 0 {
			return ErrLastAdmin
		}
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ?`, userID)
	return err
}

func (s *Store) ListUserGrants(ctx context.Context, userID int64) ([]UserGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT scope, value FROM user_grants WHERE user_id = ? ORDER BY scope, value`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserGrant
	for rows.Next() {
		var g UserGrant
		if err := rows.Scan(&g.Scope, &g.Value); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

type UserGrant struct {
	Scope string
	Value string
}

func (s *Store) SetUserGrants(ctx context.Context, userID int64, groups, machines []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_grants WHERE user_id = ?`, userID); err != nil {
		return err
	}
	insert := func(scope, value string) error {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_grants(user_id, scope, value) VALUES(?, ?, ?)`, userID, scope, value)
		return err
	}
	for _, g := range groups {
		if err := insert("group", g); err != nil {
			return err
		}
	}
	for _, m := range machines {
		if err := insert("machine", m); err != nil {
			return err
		}
	}
	return tx.Commit()
}

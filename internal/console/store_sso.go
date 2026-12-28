package console

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

var ErrSSOUserNotFound = errors.New("no matching SSO account")

func ssoUsernameBase(preferred, email string) string {
	base := strings.ToLower(strings.TrimSpace(preferred))
	if base == "" && email != "" {
		base, _, _ = strings.Cut(strings.ToLower(email), "@")
	}
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	clean := strings.Trim(b.String(), "._-")
	for len(clean) < 2 {
		clean += "1"
	}
	if len(clean) > 56 {
		clean = clean[:56]
	}
	return clean
}

// ResolveSSOUser links an OIDC identity to an existing account by subject or
// verified email, or creates a read-only account when creation is allowed.
func (s *Store) ResolveSSOUser(ctx context.Context, issuer, subject, email, preferredUsername string, emailVerified, allowCreate bool, now time.Time) (User, error) {
	issuer = strings.TrimSpace(issuer)
	subject = strings.TrimSpace(subject)
	email = strings.ToLower(strings.TrimSpace(email))
	verifiedEmail := ""
	if emailVerified {
		verifiedEmail = email
	}
	if issuer == "" || subject == "" {
		return User{}, ErrSSOUserNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	var userID int64
	err = tx.QueryRowContext(ctx, `SELECT user_id FROM user_sso_identities WHERE issuer = ? AND subject = ?`, issuer, subject).Scan(&userID)
	if err == nil {
		u, uerr := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, userID))
		if uerr != nil {
			return User{}, uerr
		}
		return u, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return User{}, err
	}
	if verifiedEmail != "" {
		u, uerr := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE email <> '' AND LOWER(email) = ? ORDER BY id LIMIT 1`, verifiedEmail))
		if uerr == nil {
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO user_sso_identities(issuer, subject, user_id, email, created_at) VALUES(?, ?, ?, ?, ?)`,
				issuer, subject, u.ID, verifiedEmail, nowText(now)); err != nil {
				return User{}, err
			}
			if err := tx.Commit(); err != nil {
				return User{}, err
			}
			return u, nil
		}
		if !errors.Is(uerr, sql.ErrNoRows) {
			return User{}, uerr
		}
	}
	if !allowCreate {
		return User{}, ErrSSOUserNotFound
	}
	base := ssoUsernameBase(preferredUsername, email)
	username := base
	for i := 0; i < 100; i++ {
		if i > 0 {
			username = base + "-" + strconv.Itoa(i+1)
		}
		var exists int
		if qerr := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username = ? COLLATE NOCASE`, username).Scan(&exists); qerr != nil {
			return User{}, qerr
		}
		if exists == 0 {
			break
		}
	}
	var exists int
	if qerr := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username = ? COLLATE NOCASE`, username).Scan(&exists); qerr != nil {
		return User{}, qerr
	}
	if exists != 0 {
		return User{}, ErrUserTaken
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO users(username, email, password_hash, role, created_at) VALUES(?, ?, '!sso', ?, ?)`,
		username, verifiedEmail, RoleUser, nowText(now))
	if err != nil {
		return User{}, err
	}
	userID, _ = res.LastInsertId()
	if _, err := tx.ExecContext(ctx, `INSERT INTO user_sso_identities(issuer, subject, user_id, email, created_at) VALUES(?, ?, ?, ?, ?)`,
		issuer, subject, userID, verifiedEmail, nowText(now)); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return User{ID: userID, Username: username, Email: verifiedEmail, Role: RoleUser, CreatedAt: now.UTC()}, nil
}

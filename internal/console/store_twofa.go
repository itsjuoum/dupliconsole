package console

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

type WebAuthnCredential struct {
	ID         string
	UserID     int64
	Name       string
	Credential webauthn.Credential
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

func (s *Store) SaveTOTPPending(ctx context.Context, userID int64, encryptedSecret string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET totp_secret_encrypted = ?, totp_enabled = 0, totp_last_used_step = 0 WHERE id = ?`, encryptedSecret, userID)
	return err
}

func (s *Store) EnableTOTP(ctx context.Context, userID int64, encryptedSecret string, lastStep int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET totp_secret_encrypted = ?, totp_enabled = 1, totp_last_used_step = ? WHERE id = ?`, encryptedSecret, lastStep, userID)
	return err
}

func (s *Store) GetTOTP(ctx context.Context, userID int64) (encryptedSecret string, enabled bool, lastStep int64, err error) {
	var enabledInt int
	err = s.db.QueryRowContext(ctx, `SELECT totp_secret_encrypted, totp_enabled, totp_last_used_step FROM users WHERE id = ?`, userID).
		Scan(&encryptedSecret, &enabledInt, &lastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, 0, ErrNotFound
	}
	return encryptedSecret, enabledInt != 0, lastStep, err
}

func (s *Store) DisableTOTP(ctx context.Context, userID int64) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET totp_secret_encrypted = '', totp_enabled = 0, totp_last_used_step = 0 WHERE id = ?`, userID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID)
	return err
}

func (s *Store) ConsumeTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET totp_last_used_step = ? WHERE id = ? AND totp_last_used_step < ?`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID int64, hashes []string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, hash := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_recovery_codes(user_id, code_hash, created_at) VALUES(?, ?, ?)`, userID, hash, nowText(now)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, hash string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE user_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`, nowText(now), userID, hash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) HasSecondFactor(ctx context.Context, userID int64) (bool, error) {
	var totp int
	if err := s.db.QueryRowContext(ctx, `SELECT totp_enabled FROM users WHERE id = ?`, userID).Scan(&totp); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, err
	}
	if totp != 0 {
		return true, nil
	}
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn_credentials WHERE user_id = ?`, userID).Scan(&count)
	return count > 0, err
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, userID int64) ([]WebAuthnCredential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT credential_id, user_id, name, credential_json, created_at, last_used_at FROM user_webauthn_credentials WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebAuthnCredential
	for rows.Next() {
		var item WebAuthnCredential
		var raw, created string
		var last sql.NullString
		if err := rows.Scan(&item.ID, &item.UserID, &item.Name, &raw, &created, &last); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &item.Credential); err != nil {
			return nil, err
		}
		item.CreatedAt, item.LastUsedAt = parseTime(created), parseTimePtr(last)
		out = append(out, item)
	}
	return out, rows.Err()
}

func webauthnCredentialID(cred webauthn.Credential) string {
	return base64.RawURLEncoding.EncodeToString(cred.ID)
}

func (s *Store) AddWebAuthnCredential(ctx context.Context, userID int64, name string, cred webauthn.Credential, now time.Time) error {
	raw, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO user_webauthn_credentials(credential_id, user_id, name, credential_json, created_at) VALUES(?, ?, ?, ?, ?)`,
		webauthnCredentialID(cred), userID, name, string(raw), nowText(now))
	return err
}

func (s *Store) UpdateWebAuthnCredential(ctx context.Context, userID int64, cred webauthn.Credential, now time.Time) error {
	raw, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE user_webauthn_credentials SET credential_json = ?, last_used_at = ? WHERE credential_id = ? AND user_id = ?`,
		string(raw), nowText(now), webauthnCredentialID(cred), userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, userID int64, credentialID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM user_webauthn_credentials WHERE credential_id = ? AND user_id = ?`, credentialID, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

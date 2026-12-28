package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type APIKey struct {
	ID                 int64
	Label              string
	Prefix             string
	Scope              string
	Machines           []string
	Groups             []string
	OrganizationID     string
	RateLimitPerMinute int
	CreatedAt          time.Time
	LastUsedAt         *time.Time
	RevokedAt          *time.Time
	ExpiresAt          *time.Time
}

func (k APIKey) Scopes() []string {
	var out []string
	for _, part := range strings.Split(k.Scope, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func isIntegrationAPIKey(k APIKey) bool {
	for _, s := range k.Scopes() {
		switch s {
		case "machines.read", "alerts.read", "alerts.acknowledge":
			return true
		}
	}
	return false
}

func apiKeyHasScope(k APIKey, scope string) bool {
	for _, s := range k.Scopes() {
		if s == "admin" || s == scope {
			return true
		}
		if s == "read_upload" && (scope == "read" || scope == "upload") {
			return true
		}
	}
	return false
}

func (s *Store) CreateAPIKey(ctx context.Context, k APIKey, keyHash string, now time.Time) (APIKey, error) {
	machines, _ := json.Marshal(nonNil(k.Machines))
	groups, _ := json.Marshal(nonNil(k.Groups))
	if k.Scope == "" {
		k.Scope = "read"
	}
	if k.OrganizationID == "" {
		k.OrganizationID = DefaultOrganizationID
	}
	var expires any
	if k.ExpiresAt != nil {
		expires = nowText(*k.ExpiresAt)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO api_keys(label, key_hash, prefix, scope, machines_json, groups_json, organization_id, rate_limit_per_minute, expires_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		k.Label, keyHash, k.Prefix, k.Scope, string(machines), string(groups), k.OrganizationID, k.RateLimitPerMinute, expires, nowText(now))
	if err != nil {
		return APIKey{}, err
	}
	k.ID, _ = res.LastInsertId()
	k.CreatedAt = now
	return k, nil
}

const apiKeyCols = `id, label, prefix, scope, machines_json, groups_json, organization_id, rate_limit_per_minute, created_at, last_used_at, revoked_at, expires_at`

func scanAPIKey(sc interface{ Scan(...any) error }) (APIKey, error) {
	var k APIKey
	var machines, groups, created string
	var used, revoked, expires sql.NullString
	err := sc.Scan(&k.ID, &k.Label, &k.Prefix, &k.Scope, &machines, &groups, &k.OrganizationID, &k.RateLimitPerMinute, &created, &used, &revoked, &expires)
	if k.OrganizationID == "" {
		k.OrganizationID = DefaultOrganizationID
	}
	if err != nil {
		return k, err
	}
	_ = json.Unmarshal([]byte(machines), &k.Machines)
	_ = json.Unmarshal([]byte(groups), &k.Groups)
	if k.Machines == nil {
		k.Machines = []string{}
	}
	if k.Groups == nil {
		k.Groups = []string{}
	}
	k.CreatedAt = parseTime(created)
	k.LastUsedAt, k.RevokedAt, k.ExpiresAt = parseTimePtr(used), parseTimePtr(revoked), parseTimePtr(expires)
	return k, nil
}

func (s *Store) ListAPIKeys(ctx context.Context) ([]APIKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+apiKeyCols+` FROM api_keys ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) RevokeAPIKey(ctx context.Context, id int64, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, nowText(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// FindAPIKey validates a raw key (not revoked/expired) and records its last
// use. Scope authorization is checked by the caller so it can return 403.
func (s *Store) FindAPIKey(ctx context.Context, raw string, now time.Time) (APIKey, error) {
	hash := sha256Hex(raw)
	k, err := scanAPIKey(s.db.QueryRowContext(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE key_hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	if err != nil {
		return k, err
	}
	if k.RevokedAt != nil || (k.ExpiresAt != nil && !k.ExpiresAt.After(now)) {
		return k, ErrNotFound
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE api_keys SET last_used_at = ? WHERE id = ?`, nowText(now), k.ID)
	return k, nil
}

// AuthenticateAPIKey validates a read/upload key and records its last use.
func (s *Store) AuthenticateAPIKey(ctx context.Context, raw, scope string, now time.Time) (APIKey, error) {
	k, err := s.FindAPIKey(ctx, raw, now)
	if err != nil {
		return k, err
	}
	if !apiKeyHasScope(k, scope) {
		return k, ErrNotFound
	}
	return k, nil
}

func apiKeyViewer(k APIKey) Viewer {
	if len(k.Machines) == 0 && len(k.Groups) == 0 {
		return Viewer{Username: "api-key", Role: RoleAdmin, All: true}
	}
	v := Viewer{Username: "api-key", Role: RoleUser, MachineIDs: map[string]bool{}, Groups: map[string]bool{}}
	for _, id := range k.Machines {
		v.MachineIDs[id] = true
	}
	for _, g := range k.Groups {
		v.Groups[g] = true
	}
	return v
}

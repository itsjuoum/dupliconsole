package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type Connector struct {
	MachineID       string
	URL             string
	AllowSelfSigned bool
	AllowHTTP       bool
	Password        string // encrypted at rest; decrypted only in memory
	LastCollectAt   *time.Time
	LastError       string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

func (s *Store) GetConnector(ctx context.Context, machineID string) (Connector, error) {
	var c Connector
	var selfSigned, allowHTTP int
	var last sql.NullString
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT machine_id, url, allow_self_signed, allow_http, password, last_collect_at, last_error, created_at, updated_at FROM connectors WHERE machine_id = ?`, machineID).
		Scan(&c.MachineID, &c.URL, &selfSigned, &allowHTTP, &c.Password, &last, &c.LastError, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	c.AllowSelfSigned, c.AllowHTTP = selfSigned != 0, allowHTTP != 0
	c.LastCollectAt = parseTimePtr(last)
	c.CreatedAt, c.UpdatedAt = parseTime(created), parseTime(updated)
	return c, nil
}

func (s *Store) ListConnectors(ctx context.Context) ([]Connector, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT machine_id, url, allow_self_signed, allow_http, password, last_collect_at, last_error, created_at, updated_at FROM connectors ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Connector
	for rows.Next() {
		var c Connector
		var selfSigned, allowHTTP int
		var last sql.NullString
		var created, updated string
		if err := rows.Scan(&c.MachineID, &c.URL, &selfSigned, &allowHTTP, &c.Password, &last, &c.LastError, &created, &updated); err != nil {
			return nil, err
		}
		c.AllowSelfSigned, c.AllowHTTP = selfSigned != 0, allowHTTP != 0
		c.LastCollectAt = parseTimePtr(last)
		c.CreatedAt, c.UpdatedAt = parseTime(created), parseTime(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) SaveConnector(ctx context.Context, c Connector, now time.Time) error {
	selfSigned, allowHTTP := 0, 0
	if c.AllowSelfSigned {
		selfSigned = 1
	}
	if c.AllowHTTP {
		allowHTTP = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO connectors(machine_id, url, allow_self_signed, allow_http, password, last_error, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(machine_id) DO UPDATE SET url = excluded.url, allow_self_signed = excluded.allow_self_signed, allow_http = excluded.allow_http,
		password = CASE WHEN excluded.password = '' THEN connectors.password ELSE excluded.password END,
		last_error = excluded.last_error, updated_at = excluded.updated_at`,
		c.MachineID, c.URL, selfSigned, allowHTTP, c.Password, c.LastError, nowText(now), nowText(now))
	return err
}

func (s *Store) ConnectorCollected(ctx context.Context, machineID, errMsg string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE connectors SET last_collect_at = ?, last_error = ?, updated_at = ? WHERE machine_id = ?`, nowText(now), clipRunes(errMsg, 500), nowText(now), machineID)
	return err
}

func (s *Store) DeleteConnector(ctx context.Context, machineID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM connectors WHERE machine_id = ?`, machineID)
	return err
}

// FindMachineByName matches an active machine by reported name or console
// alias. Duplicati 2.4 often omits machine-id from system info, so this is the
// bridge that keeps direct imports attached to an already enrolled agent.
func (s *Store) FindMachineByName(ctx context.Context, name string) (Machine, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Machine{}, ErrNotFound
	}
	m, err := scanMachine(s.db.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines
		WHERE status = ? AND (lower(machine_name) = lower(?) OR lower(alias) = lower(?))
		ORDER BY CASE WHEN machine_name = ? THEN 0 ELSE 1 END, COALESCE(last_seen_at, approved_at) DESC LIMIT 1`, StatusActive, name, name, name))
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotFound
	}
	if err == nil {
		m.Tags, err = s.machineTags(ctx, m.ID)
	}
	return m, err
}

// FindMachineByReportedID locates an existing server by Duplicati's machine id.
func (s *Store) FindMachineByReportedID(ctx context.Context, reportedID string) (Machine, error) {
	if strings.TrimSpace(reportedID) == "" {
		return Machine{}, ErrNotFound
	}
	m, err := scanMachine(s.db.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE reported_machine_id = ? AND status = ? ORDER BY created_at LIMIT 1`, reportedID, StatusActive))
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotFound
	}
	if err == nil {
		m.Tags, err = s.machineTags(ctx, m.ID)
	}
	return m, err
}

// EnsureDirectMachine creates a console-side server record for a Duplicati
// server reached over its HTTP API. It has no agent token and never creates a
// WebSocket connection; the random token id simply keeps the schema invariant.
func (s *Store) EnsureDirectMachine(ctx context.Context, reportedID, name string, now time.Time) (Machine, error) {
	reportedID = strings.TrimSpace(reportedID)
	if reportedID != "" {
		if m, err := s.FindMachineByReportedID(ctx, reportedID); err == nil {
			return m, nil
		} else if !errors.Is(err, ErrNotFound) {
			return Machine{}, err
		}
	}
	if reportedID == "" {
		reportedID = "direct-" + newRandomID(8)
	}
	if strings.TrimSpace(name) == "" {
		name = "Duplicati server"
	}
	meta, _ := json.Marshal(map[string]string{"source": "duplicati-api"})
	id := newRandomID(16)
	_, err := s.db.ExecContext(ctx, `INSERT INTO machines(id, reported_machine_id, machine_name, status, token_id, metadata_json, created_at, approved_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		id, reportedID, name, StatusActive, newRandomID(8), string(meta), nowText(now), nowText(now))
	if err != nil {
		return Machine{}, err
	}
	return s.GetMachine(ctx, id)
}

// PromoteProvisionalMachine attaches the real Duplicati machine id once logs
// reveal it. It only touches a direct-managed record that still has a
// provisional id.
func (s *Store) PromoteProvisionalMachine(ctx context.Context, machineID, reportedID, name string) error {
	if reportedID == "" {
		return nil
	}
	m, err := s.GetMachine(ctx, machineID)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(m.ReportedMachineID, "direct-") || m.ReportedMachineID == reportedID {
		if name != "" && m.MachineName == "Duplicati server" {
			_, _ = s.db.ExecContext(ctx, `UPDATE machines SET machine_name = ? WHERE id = ?`, name, machineID)
		}
		return nil
	}
	if _, err := s.FindMachineByReportedID(ctx, reportedID); err == nil {
		// A real machine already exists; do not rewrite identity and create a
		// duplicate relationship. The administrator can merge later.
		return nil
	}
	_, err = s.db.ExecContext(ctx, `UPDATE machines SET reported_machine_id = ? WHERE id = ?`, reportedID, machineID)
	return err
}

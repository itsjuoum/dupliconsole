package console

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	CaseOpen     = "open"
	CaseResolved = "resolved"

	caseOpened       = "opened"
	caseReopened     = "reopened"
	caseRepeated     = "repeated"
	caseAcknowledged = "acknowledged"
	caseResolvedKind = "resolved"
)

type AlertCase struct {
	ID              int64
	CaseKey         string
	MachineID       string
	MachineName     string
	BackupID        string
	BackupName      string
	Problem         string
	Title           string
	Status          string
	Incident        int
	Reports         int
	OpenedAt        time.Time
	LastReportedAt  time.Time
	ResolvedAt      *time.Time
	ResolvedReason  string
	AcknowledgedAt  *time.Time
	AcknowledgedBy  string
	AcknowledgedRef string
	TicketProvider  string
	TicketRef       string
	TicketURL       string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type AlertCaseEvent struct {
	ID       int64
	CaseID   int64
	Time     time.Time
	Kind     string
	Incident int
	Source   string
	SourceID string
	Detail   string
}

func caseProblemForAlertKind(kind string) string {
	switch kind {
	case "backup_failed":
		return "backup_failed"
	case "backup_warning":
		return "backup_warning"
	case "backup_overdue":
		return "backup_missed"
	case "backup_changed_files", "backup_slow":
		return "backup_abnormality"
	case "restore_test_failed":
		return "restore_test_failed"
	case "restore_test_overdue":
		return "restore_test_overdue"
	default:
		return ""
	}
}

func caseAlertKinds(problem string) []string {
	switch problem {
	case "backup_failed":
		return []string{"backup_failed"}
	case "backup_warning":
		return []string{"backup_warning"}
	case "backup_missed":
		return []string{"backup_overdue"}
	case "backup_abnormality":
		return []string{"backup_changed_files", "backup_slow"}
	case "restore_test_failed":
		return []string{"restore_test_failed"}
	case "restore_test_overdue":
		return []string{"restore_test_overdue"}
	default:
		return nil
	}
}

func caseProblemLabel(problem string) string {
	switch problem {
	case "backup_failed":
		return "Backup failed"
	case "backup_warning":
		return "Backup completed with warnings"
	case "backup_missed":
		return "Backup missed"
	case "backup_abnormality":
		return "Backup abnormality"
	case "restore_test_failed":
		return "Restore test failed"
	case "restore_test_overdue":
		return "Restore test overdue"
	default:
		return categoryTitle(problem)
	}
}

func caseSourceForKind(kind string) string {
	switch kind {
	case "backup_failed", "backup_warning":
		return "backup report"
	case "backup_overdue", "backup_changed_files", "backup_slow":
		return "analysis"
	case "restore_test_failed":
		return "restore test report"
	case "restore_test_overdue":
		return "restore test policy"
	default:
		return "report"
	}
}

func (s *Store) CasesEnabled(ctx context.Context) bool {
	v, ok, err := s.GetSetting(ctx, "cases.enabled")
	return err == nil && ok && v == "1"
}

func (s *Store) SetCasesEnabled(ctx context.Context, enabled bool) error {
	value := "0"
	if enabled {
		value = "1"
	}
	return s.SetSetting(ctx, "cases.enabled", value)
}

const caseCols = `id, case_key, machine_id, machine_name, backup_id, backup_name, problem, title, status, incident, reports, opened_at, last_reported_at, resolved_at, resolved_reason, acknowledged_at, acknowledged_by, acknowledged_ref, ticket_provider, ticket_ref, ticket_url, created_at, updated_at`

func scanCase(sc interface{ Scan(...any) error }) (AlertCase, error) {
	var c AlertCase
	var opened, last, created, updated string
	var resolved, ack sql.NullString
	err := sc.Scan(&c.ID, &c.CaseKey, &c.MachineID, &c.MachineName, &c.BackupID, &c.BackupName, &c.Problem, &c.Title, &c.Status, &c.Incident, &c.Reports,
		&opened, &last, &resolved, &c.ResolvedReason, &ack, &c.AcknowledgedBy, &c.AcknowledgedRef, &c.TicketProvider, &c.TicketRef, &c.TicketURL, &created, &updated)
	if err != nil {
		return c, err
	}
	c.OpenedAt, c.LastReportedAt, c.CreatedAt, c.UpdatedAt = parseTime(opened), parseTime(last), parseTime(created), parseTime(updated)
	c.ResolvedAt, c.AcknowledgedAt = parseTimePtr(resolved), parseTimePtr(ack)
	return c, nil
}

// RecordCaseProblem applies one newly reported problem to its case. It is a
// no-op when cases are turned off so tracking starts with the next report.
func (s *Store) RecordCaseProblem(ctx context.Context, alert Alert, now time.Time) error {
	if !s.CasesEnabled(ctx) {
		return nil
	}
	problem := caseProblemForAlertKind(alert.Kind)
	if problem == "" {
		return nil
	}
	backupName := defaultString(alert.BackupName, alert.BackupID)
	machineName := alert.MachineName
	if machineName == "" {
		if m, err := s.GetMachine(ctx, alert.MachineID); err == nil {
			machineName = m.DisplayName()
		}
	}
	title := caseProblemLabel(problem) + ": " + backupName
	source := caseSourceForKind(alert.Kind)
	detail := clipRunes(alert.Title, 400)
	if d := strings.TrimSpace(alert.Detail); d != "" {
		detail += ": " + clipRunes(d, 1600)
	}
	key := alert.MachineID + "|" + alert.BackupID + "|" + problem
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	var status string
	var incident int
	err = tx.QueryRowContext(ctx, `SELECT id, status, incident FROM alert_cases WHERE case_key = ?`, key).Scan(&id, &status, &incident)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.ExecContext(ctx, `INSERT INTO alert_cases(case_key, machine_id, machine_name, backup_id, backup_name, problem, title, status, incident, reports, opened_at, last_reported_at, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?)`,
			key, alert.MachineID, machineName, alert.BackupID, backupName, problem, title, CaseOpen, nowText(now), nowText(now), nowText(now), nowText(now))
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		incident = 1
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, ?, ?)`,
			id, nowText(now), caseOpened, incident, source, alert.RunID, detail); err != nil {
			return err
		}
	case err != nil:
		return err
	case status == CaseResolved:
		incident++
		if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET machine_name = ?, backup_name = ?, title = ?, status = ?, incident = ?, reports = 1, opened_at = ?, last_reported_at = ?, resolved_at = NULL, resolved_reason = '', acknowledged_at = NULL, acknowledged_by = '', acknowledged_ref = '', ticket_provider = '', ticket_ref = '', ticket_url = '', updated_at = ? WHERE id = ?`,
			machineName, backupName, title, CaseOpen, incident, nowText(now), nowText(now), nowText(now), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, ?, ?)`,
			id, nowText(now), caseReopened, incident, source, alert.RunID, detail); err != nil {
			return err
		}
	default:
		if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET machine_name = ?, backup_name = ?, title = ?, reports = reports + 1, last_reported_at = ?, updated_at = ? WHERE id = ?`,
			machineName, backupName, title, nowText(now), nowText(now), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, ?, ?)`,
			id, nowText(now), caseRepeated, incident, source, alert.RunID, detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ResolveCaseProblem(ctx context.Context, machineID, backupID, problem, reason, source, sourceID, detail string, now time.Time) error {
	if !s.CasesEnabled(ctx) {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, incident FROM alert_cases WHERE machine_id = ? AND backup_id = ? AND problem = ? AND status <> ?`, machineID, backupID, problem, CaseResolved)
	if err != nil {
		return err
	}
	type openCase struct {
		id, incident int64
	}
	var open []openCase
	for rows.Next() {
		var oc openCase
		if err := rows.Scan(&oc.id, &oc.incident); err != nil {
			rows.Close()
			return err
		}
		open = append(open, oc)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(open) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, oc := range open {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET status = ?, resolved_at = ?, resolved_reason = ?, updated_at = ? WHERE id = ?`, CaseResolved, nowText(now), reason, nowText(now), oc.id); err != nil {
			return err
		}
		eventDetail := reason
		if strings.TrimSpace(detail) != "" {
			eventDetail += " — " + detail
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, ?, ?)`,
			oc.id, nowText(now), caseResolvedKind, oc.incident, source, sourceID, clipRunes(eventDetail, 2000)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ResolveCaseByID(ctx context.Context, id int64, reason, source, detail string, now time.Time) error {
	c, err := s.GetCase(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if c.Status == CaseResolved {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET status = ?, resolved_at = ?, resolved_reason = ?, updated_at = ? WHERE id = ?`, CaseResolved, nowText(now), reason, nowText(now), id); err != nil {
		return err
	}
	eventDetail := reason
	if strings.TrimSpace(detail) != "" {
		eventDetail += " — " + detail
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, '', ?)`,
		id, nowText(now), caseResolvedKind, c.Incident, source, clipRunes(eventDetail, 2000)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AcknowledgeCase(ctx context.Context, id int64, by, ref string, now time.Time) error {
	c, err := s.GetCase(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if c.Status == CaseResolved {
		return nil
	}
	by = defaultString(strings.TrimSpace(by), "administrator")
	ref = strings.TrimSpace(ref)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET acknowledged_at = ?, acknowledged_by = ?, acknowledged_ref = ?, updated_at = ? WHERE id = ?`, nowText(now), clipRunes(by, 120), clipRunes(ref, 120), nowText(now), id); err != nil {
		return err
	}
	detail := "Acknowledged by " + by
	if ref != "" {
		detail += " with reference " + ref
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, '', ?)`,
		id, nowText(now), caseAcknowledged, c.Incident, "manual", clipRunes(detail, 2000)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetCase(ctx context.Context, id int64) (AlertCase, error) {
	c, err := scanCase(s.db.QueryRowContext(ctx, `SELECT `+caseCols+` FROM alert_cases WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

type CaseFilter struct {
	Status     string
	MachineIDs []string
	Limit      int
}

func (s *Store) OpenCaseCountsByMachine(ctx context.Context, machineIDs []string) (map[string]int, error) {
	out := map[string]int{}
	if len(machineIDs) == 0 {
		return out, nil
	}
	q := `SELECT machine_id, COUNT(*) FROM alert_cases WHERE status = ?`
	clause, args := machineIDClause("machine_id", machineIDs)
	args = append([]any{CaseOpen}, args...)
	rows, err := s.db.QueryContext(ctx, q+clause+` GROUP BY machine_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var machineID string
		var count int
		if err := rows.Scan(&machineID, &count); err != nil {
			return nil, err
		}
		out[machineID] = count
	}
	return out, rows.Err()
}

func (s *Store) ListCases(ctx context.Context, f CaseFilter) ([]AlertCase, error) {
	var where []string
	var args []any
	if f.Status == CaseOpen || f.Status == CaseResolved {
		where = append(where, "status = ?")
		args = append(args, f.Status)
	}
	if len(f.MachineIDs) > 0 {
		marks := make([]string, len(f.MachineIDs))
		for i, id := range f.MachineIDs {
			marks[i] = "?"
			args = append(args, id)
		}
		where = append(where, "machine_id IN ("+strings.Join(marks, ",")+")")
	}
	q := `SELECT ` + caseCols + ` FROM alert_cases`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q += ` ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, last_reported_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertCase
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type CaseEventEnvelope struct {
	Event AlertCaseEvent
	Case  AlertCase
}

func (s *Store) ListUnnotifiedCaseEvents(ctx context.Context, limit int) ([]CaseEventEnvelope, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ce.id, ce.case_id, ce.ts, ce.kind, ce.incident, ce.source, ce.source_id, ce.detail,
		c.machine_id, c.machine_name, c.backup_id, c.backup_name, c.problem, c.title, c.status, c.opened_at, c.resolved_reason, c.acknowledged_at
		FROM alert_case_events ce JOIN alert_cases c ON c.id = ce.case_id
		WHERE ce.notified_at IS NULL AND ce.kind IN (?, ?, ?, ?)
		ORDER BY ce.ts ASC, ce.id ASC LIMIT ?`, caseOpened, caseReopened, caseRepeated, caseResolvedKind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CaseEventEnvelope
	for rows.Next() {
		var ev CaseEventEnvelope
		var ts, opened string
		var ack sql.NullString
		if err := rows.Scan(&ev.Event.ID, &ev.Event.CaseID, &ts, &ev.Event.Kind, &ev.Event.Incident, &ev.Event.Source, &ev.Event.SourceID, &ev.Event.Detail,
			&ev.Case.MachineID, &ev.Case.MachineName, &ev.Case.BackupID, &ev.Case.BackupName, &ev.Case.Problem, &ev.Case.Title, &ev.Case.Status, &opened, &ev.Case.ResolvedReason, &ack); err != nil {
			return nil, err
		}
		ev.Event.Time = parseTime(ts)
		ev.Case.ID = ev.Event.CaseID
		ev.Case.OpenedAt = parseTime(opened)
		ev.Case.AcknowledgedAt = parseTimePtr(ack)
		out = append(out, ev)
	}
	return out, rows.Err()
}

type IntegrationEventRef struct {
	Kind      string
	ID        int64
	CaseID    int64
	Time      time.Time
	MachineID string
}

// ListIntegrationEventRefs pages merged case events and alerts in SQL so a
// busy history never silently drops newer records before pagination.
func (s *Store) ListIntegrationEventRefs(ctx context.Context, machineIDs []string, since time.Time, limit, offset int) ([]IntegrationEventRef, bool, error) {
	if len(machineIDs) == 0 || limit <= 0 {
		return nil, false, nil
	}
	caseMarks := make([]string, len(machineIDs))
	alertMarks := make([]string, len(machineIDs))
	for i := range machineIDs {
		caseMarks[i] = "?"
		alertMarks[i] = "?"
	}
	var args []any
	args = append(args, caseOpened, caseReopened, caseRepeated, caseResolvedKind)
	for _, id := range machineIDs {
		args = append(args, id)
	}
	caseQuery := `SELECT 'case' AS kind, ce.id AS id, ce.case_id AS case_id, ce.ts AS ts, c.machine_id AS machine_id
		FROM alert_case_events ce JOIN alert_cases c ON c.id = ce.case_id
		WHERE ce.kind IN (?, ?, ?, ?)
		AND c.machine_id IN (` + strings.Join(caseMarks, ",") + `)`
	if !since.IsZero() {
		caseQuery += ` AND ce.ts >= ?`
		args = append(args, nowText(since))
	}
	caseQuery += ` AND NOT (ce.kind = ? AND c.acknowledged_at IS NOT NULL AND ce.ts >= c.acknowledged_at)`
	args = append(args, caseRepeated)

	alertQuery := `SELECT 'alert' AS kind, a.id AS id, 0 AS case_id, a.created_at AS ts, a.machine_id AS machine_id
		FROM alerts a
		WHERE a.machine_id IN (` + strings.Join(alertMarks, ",") + `)`
	for _, id := range machineIDs {
		args = append(args, id)
	}
	if !since.IsZero() {
		alertQuery += ` AND a.created_at >= ?`
		args = append(args, nowText(since))
	}

	query := `SELECT kind, id, case_id, ts, machine_id FROM (` + caseQuery + ` UNION ALL ` + alertQuery + `)
		ORDER BY ts ASC, kind ASC, id ASC LIMIT ? OFFSET ?`
	args = append(args, limit+1, offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []IntegrationEventRef
	for rows.Next() {
		var ref IntegrationEventRef
		var ts string
		if err := rows.Scan(&ref.Kind, &ref.ID, &ref.CaseID, &ts, &ref.MachineID); err != nil {
			return nil, false, err
		}
		ref.Time = parseTime(ts)
		out = append(out, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func (s *Store) IntegrationCaseEventsByIDs(ctx context.Context, ids []int64) (map[int64]CaseEventEnvelope, error) {
	out := map[int64]CaseEventEnvelope{}
	if len(ids) == 0 {
		return out, nil
	}
	marks := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		marks[i] = "?"
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ce.id, ce.case_id, ce.ts, ce.kind, ce.incident, ce.source, ce.source_id, ce.detail,
		c.machine_id, c.machine_name, c.backup_id, c.backup_name, c.problem, c.title, c.status, c.opened_at, c.resolved_reason, c.acknowledged_at
		FROM alert_case_events ce JOIN alert_cases c ON c.id = ce.case_id
		WHERE ce.id IN (`+strings.Join(marks, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ev CaseEventEnvelope
		var ts, opened string
		var ack sql.NullString
		if err := rows.Scan(&ev.Event.ID, &ev.Event.CaseID, &ts, &ev.Event.Kind, &ev.Event.Incident, &ev.Event.Source, &ev.Event.SourceID, &ev.Event.Detail,
			&ev.Case.MachineID, &ev.Case.MachineName, &ev.Case.BackupID, &ev.Case.BackupName, &ev.Case.Problem, &ev.Case.Title, &ev.Case.Status, &opened, &ev.Case.ResolvedReason, &ack); err != nil {
			return nil, err
		}
		ev.Event.Time = parseTime(ts)
		ev.Case.ID = ev.Event.CaseID
		ev.Case.OpenedAt = parseTime(opened)
		ev.Case.AcknowledgedAt = parseTimePtr(ack)
		out[ev.Event.ID] = ev
	}
	return out, rows.Err()
}
func (s *Store) MarkCaseEventNotified(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert_case_events SET notified_at = ? WHERE id = ?`, nowText(now), id)
	return err
}

func (s *Store) ListCaseEvents(ctx context.Context, caseID int64, limit int) ([]AlertCaseEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, case_id, ts, kind, incident, source, source_id, detail FROM alert_case_events WHERE case_id = ? ORDER BY ts DESC, id DESC LIMIT ?`, caseID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertCaseEvent
	for rows.Next() {
		var e AlertCaseEvent
		var ts string
		if err := rows.Scan(&e.ID, &e.CaseID, &ts, &e.Kind, &e.Incident, &e.Source, &e.SourceID, &e.Detail); err != nil {
			return nil, err
		}
		e.Time = parseTime(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ExpireCases(ctx context.Context, now time.Time) error {
	cutoff := nowText(now.Add(-30 * 24 * time.Hour))
	rows, err := s.db.QueryContext(ctx, `SELECT id, incident FROM alert_cases WHERE status <> ? AND last_reported_at < ?`, CaseResolved, cutoff)
	if err != nil {
		return err
	}
	type openCase struct{ id, incident int64 }
	var ids []openCase
	for rows.Next() {
		var oc openCase
		if err := rows.Scan(&oc.id, &oc.incident); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, oc)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, oc := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET status = ?, resolved_at = ?, resolved_reason = ?, updated_at = ? WHERE id = ?`, CaseResolved, nowText(now), "Expired", nowText(now), oc.id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, '', ?)`,
			oc.id, nowText(now), caseResolvedKind, oc.incident, "expiry", "Expired after 30 days without a new report"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ResolveCasesForMachine(ctx context.Context, machineID, reason, source, detail string, now time.Time) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, incident FROM alert_cases WHERE machine_id = ? AND status <> ?`, machineID, CaseResolved)
	if err != nil {
		return err
	}
	type openCase struct{ id, incident int64 }
	var ids []openCase
	for rows.Next() {
		var oc openCase
		if err := rows.Scan(&oc.id, &oc.incident); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, oc)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, oc := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_cases SET status = ?, resolved_at = ?, resolved_reason = ?, updated_at = ? WHERE id = ?`, CaseResolved, nowText(now), reason, nowText(now), oc.id); err != nil {
			return err
		}
		eventDetail := reason
		if strings.TrimSpace(detail) != "" {
			eventDetail += " — " + detail
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, ?, '', ?)`,
			oc.id, nowText(now), caseResolvedKind, oc.incident, source, clipRunes(eventDetail, 2000)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) activeCaseAlertExists(ctx context.Context, machineID, backupID, problem string, exceptAlertID int64) (bool, error) {
	kinds := caseAlertKinds(problem)
	if len(kinds) == 0 {
		return false, nil
	}
	args := []any{machineID, backupID, AlertResolved, exceptAlertID}
	marks := make([]string, len(kinds))
	for i, k := range kinds {
		marks[i] = "?"
		args = append(args, k)
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE machine_id = ? AND backup_id = ? AND status <> ? AND id <> ? AND kind IN (`+strings.Join(marks, ",")+`)`, args...).Scan(&n)
	return n > 0, err
}

func caseReasonForProblem(problem string) string {
	if problem == "backup_abnormality" {
		return "A successful backup"
	}
	return "A later report"
}

package console

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

type PSACaseEvent struct {
	EventID    int64
	CaseID     int64
	Time       time.Time
	Kind       string
	Incident   int
	Source     string
	SourceID   string
	Detail     string
	CaseStatus string
	Problem    string
	AckedAt    *time.Time
}

type PSATicketEvent struct {
	ID             int64
	EventID        int64
	CaseID         int64
	EventKey       string
	Incident       int
	Time           time.Time
	SourceEventKey string
	SourceID       string
	Detail         string
	Status         string
	Attempts       int
	NextAttemptAt  time.Time
	LastError      string
	CreatedAt      time.Time
	SentAt         *time.Time
}

func (s *Store) ListUnqueuedPSACaseEvents(ctx context.Context, limit int) ([]PSACaseEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ce.id, ce.case_id, ce.ts, ce.kind, ce.incident, ce.source, ce.source_id, ce.detail, c.status, c.problem, c.acknowledged_at
		FROM alert_case_events ce JOIN alert_cases c ON c.id = ce.case_id
		WHERE ce.kind IN (?, ?, ?, ?)
		AND NOT EXISTS (SELECT 1 FROM psa_ticket_events p WHERE p.event_id = ce.id)
		ORDER BY ce.ts ASC, ce.id ASC LIMIT ?`, caseOpened, caseReopened, caseRepeated, caseResolvedKind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PSACaseEvent
	for rows.Next() {
		var ev PSACaseEvent
		var ts string
		var ack sql.NullString
		if err := rows.Scan(&ev.EventID, &ev.CaseID, &ts, &ev.Kind, &ev.Incident, &ev.Source, &ev.SourceID, &ev.Detail, &ev.CaseStatus, &ev.Problem, &ack); err != nil {
			return nil, err
		}
		ev.Time = parseTime(ts)
		ev.AckedAt = parseTimePtr(ack)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) EnqueuePSATicketEvent(ctx context.Context, ev PSACaseEvent, eventKey, status string, now time.Time) error {
	if status == "" {
		status = "pending"
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO psa_ticket_events(event_id, case_id, event_key, incident, ts, source_event_key, source_id, detail, status, attempts, next_attempt_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		ev.EventID, ev.CaseID, eventKey, ev.Incident, nowText(ev.Time), caseEventSourceKey(ev.Problem, ev.Kind, ev.Source, ""), ev.SourceID, ev.Detail, status, nowText(now), nowText(now))
	return err
}

const psaTicketCols = `id, event_id, case_id, event_key, incident, ts, source_event_key, source_id, detail, status, attempts, next_attempt_at, last_error, created_at, sent_at`

func scanPSATicketEvent(sc interface{ Scan(...any) error }) (PSATicketEvent, error) {
	var ev PSATicketEvent
	var ts, next, created string
	var sent sql.NullString
	err := sc.Scan(&ev.ID, &ev.EventID, &ev.CaseID, &ev.EventKey, &ev.Incident, &ts, &ev.SourceEventKey, &ev.SourceID, &ev.Detail, &ev.Status, &ev.Attempts, &next, &ev.LastError, &created, &sent)
	if err != nil {
		return ev, err
	}
	ev.Time, ev.NextAttemptAt, ev.CreatedAt = parseTime(ts), parseTime(next), parseTime(created)
	ev.SentAt = parseTimePtr(sent)
	return ev, nil
}

func (s *Store) DuePSATicketEvents(ctx context.Context, now time.Time, limit int) ([]PSATicketEvent, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+psaTicketCols+` FROM psa_ticket_events WHERE status = 'pending' AND next_attempt_at <= ? ORDER BY id LIMIT ?`, nowText(now), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PSATicketEvent
	for rows.Next() {
		ev, err := scanPSATicketEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) MarkPSATicketEventSent(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE psa_ticket_events SET status = 'sent', attempts = attempts + 1, sent_at = ?, last_error = '' WHERE id = ?`, nowText(now), id)
	if err != nil {
		return err
	}
	return nil
}

func (s *Store) FailPSATicketEvent(ctx context.Context, id int64, errMsg string, now time.Time, maxAttempts int) error {
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	var attempts int
	if err := s.db.QueryRowContext(ctx, `SELECT attempts FROM psa_ticket_events WHERE id = ?`, id).Scan(&attempts); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	attempts++
	status := "pending"
	if attempts >= maxAttempts {
		status = "failed"
	}
	_, err := s.db.ExecContext(ctx, `UPDATE psa_ticket_events SET attempts = ?, last_error = ?, status = ?, next_attempt_at = ? WHERE id = ?`,
		attempts, clipRunes(errMsg, 500), status, nowText(now.Add(retryBackoff(attempts))), id)
	return err
}

func (s *Store) GetCaseByTicketRef(ctx context.Context, ref string) (AlertCase, error) {
	c, err := scanCase(s.db.QueryRowContext(ctx, `SELECT `+caseCols+` FROM alert_cases WHERE ticket_ref = ? ORDER BY updated_at DESC, id DESC LIMIT 1`, strings.TrimSpace(ref)))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

func (s *Store) SetCaseTicket(ctx context.Context, caseID int64, provider, ref, url string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE alert_cases SET ticket_provider = ?, ticket_ref = ?, ticket_url = ?, updated_at = ? WHERE id = ?`,
		clipRunes(provider, 80), clipRunes(ref, 200), clipRunes(url, 500), nowText(now), caseID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

package console

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	AlertOpen         = "open"
	AlertAcknowledged = "acknowledged"
	AlertResolved     = "resolved"

	// Legacy notification modes remain accepted so existing rules keep working.
	NotifyOff      = "off"
	NotifyAll      = "all"
	NotifyWarnings = "warnings"
	NotifyErrors   = "errors"

	NotifyInfo     = "info"
	NotifyWarning  = "warning"
	NotifyError    = "error"
	NotifyCritical = "critical"
)

// normalizeNotifyLevel maps legacy modes to the four severity levels.
func normalizeNotifyLevel(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off":
		return NotifyOff
	case "all", "info":
		return NotifyInfo
	case "warnings", "warning":
		return NotifyWarning
	case "errors", "error":
		return NotifyError
	case "critical":
		return NotifyCritical
	default:
		return ""
	}
}

func notifyLevelRank(level string) int {
	switch normalizeNotifyLevel(level) {
	case NotifyInfo:
		return 0
	case NotifyWarning:
		return 1
	case NotifyError:
		return 2
	case NotifyCritical:
		return 3
	default:
		return -1
	}
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "info":
		return 0
	case "warning":
		return 1
	case "error":
		return 2
	case "critical":
		return 3
	default:
		return 1
	}
}

func shouldNotifyLevel(threshold, severity string) bool {
	threshold = normalizeNotifyLevel(threshold)
	if threshold == "" || threshold == NotifyOff {
		return false
	}
	return severityRank(severity) >= notifyLevelRank(threshold)
}

type NotifyTarget struct {
	Level     string
	EmailTo   string
	NtfyTopic string
}

type Alert struct {
	ID             int64
	Fingerprint    string
	Kind           string
	Severity       string
	MachineID      string
	BackupID       string
	BackupName     string
	RunID          string
	Title          string
	Detail         string
	Status         string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	AcknowledgedAt *time.Time
	ResolvedAt     *time.Time
	NotifiedAt     *time.Time
	MachineName    string
}

type JobRule struct {
	MachineID              string
	BackupID               string
	BackupName             string
	NotifyMode             string
	EmailTo                string
	NtfyTopic              string
	ModifiedFilesThreshold int64
	DurationAlertPercent   int
	ScheduleMinutes        int
	ToleranceMinutes       int
	ScheduleDays           string
	ScheduleTime           string
	UpdatedAt              time.Time
}

type MachineNotifyRule struct {
	MachineID   string
	NotifyLevel string
	EmailTo     string
	NtfyTopic   string
	UpdatedAt   time.Time
}

type GroupNotifyRule struct {
	GroupName   string
	NotifyLevel string
	EmailTo     string
	NtfyTopic   string
	UpdatedAt   time.Time
}

const alertCols = `a.id, a.fingerprint, a.kind, a.severity, a.machine_id, a.backup_id, a.backup_name, a.run_id, a.title, a.detail, a.status, a.created_at, a.updated_at, a.acknowledged_at, a.resolved_at, a.notified_at, COALESCE(NULLIF(m.alias, ''), m.machine_name, '')`

func scanAlert(sc interface{ Scan(...any) error }) (Alert, error) {
	var a Alert
	var created, updated string
	var ack, resolved, notified sql.NullString
	err := sc.Scan(&a.ID, &a.Fingerprint, &a.Kind, &a.Severity, &a.MachineID, &a.BackupID, &a.BackupName, &a.RunID, &a.Title, &a.Detail, &a.Status,
		&created, &updated, &ack, &resolved, &notified, &a.MachineName)
	if err != nil {
		return a, err
	}
	a.CreatedAt, a.UpdatedAt = parseTime(created), parseTime(updated)
	a.AcknowledgedAt, a.ResolvedAt, a.NotifiedAt = parseTimePtr(ack), parseTimePtr(resolved), parseTimePtr(notified)
	return a, nil
}

// RaiseAlert creates an active alert or refreshes an existing one. A resolved
// alert with the same fingerprint is reopened as a new occurrence.
func (s *Store) RaiseAlert(ctx context.Context, a Alert, now time.Time) (Alert, bool, error) {
	if a.Fingerprint == "" {
		return Alert{}, false, errors.New("alert fingerprint is required")
	}
	if a.Status == "" {
		a.Status = AlertOpen
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Alert{}, false, err
	}
	defer tx.Rollback()
	var id int64
	var status, oldRunID string
	newOccurrence := false
	report := false
	err = tx.QueryRowContext(ctx, `SELECT id, status, run_id FROM alerts WHERE fingerprint = ?`, a.Fingerprint).Scan(&id, &status, &oldRunID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.ExecContext(ctx, `INSERT INTO alerts(fingerprint, kind, severity, machine_id, backup_id, backup_name, run_id, title, detail, status, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.Fingerprint, a.Kind, a.Severity, a.MachineID, a.BackupID, a.BackupName, a.RunID, a.Title, a.Detail, a.Status, nowText(now), nowText(now))
		if err != nil {
			return Alert{}, false, err
		}
		id, _ = res.LastInsertId()
		status = a.Status
		newOccurrence = true
		report = true
	case err != nil:
		return Alert{}, false, err
	default:
		reopen := status == AlertResolved
		_, err := tx.ExecContext(ctx, `UPDATE alerts SET kind = ?, severity = ?, machine_id = ?, backup_id = ?, backup_name = ?, run_id = ?, title = ?, detail = ?, status = ?, updated_at = ?,
			created_at = CASE WHEN ? THEN ? ELSE created_at END,
			resolved_at = CASE WHEN ? THEN NULL ELSE resolved_at END,
			acknowledged_at = CASE WHEN ? THEN NULL ELSE acknowledged_at END,
			notified_at = CASE WHEN ? THEN NULL ELSE notified_at END
			WHERE id = ?`,
			a.Kind, a.Severity, a.MachineID, a.BackupID, a.BackupName, a.RunID, a.Title, a.Detail, map[bool]string{true: AlertOpen, false: status}[reopen], nowText(now),
			reopen, nowText(now), reopen, reopen, reopen, id)
		if err != nil {
			return Alert{}, false, err
		}
		if reopen {
			status = AlertOpen
			newOccurrence = true
		}
		report = reopen || (strings.TrimSpace(a.RunID) != "" && a.RunID != oldRunID)
	}
	if err := tx.Commit(); err != nil {
		return Alert{}, false, err
	}
	out, err := s.GetAlert(ctx, id)
	if err == nil && report {
		if cerr := s.RecordCaseProblem(ctx, out, now); cerr != nil {
			return out, newOccurrence, cerr
		}
	}
	return out, newOccurrence, err
}

// RecordResolvedAlert stores a closed informational entry (for example a
// successful run under an "all runs" notification rule) so it can be delivered
// once without appearing as an active alert.
func (s *Store) RecordResolvedAlert(ctx context.Context, a Alert, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO alerts(fingerprint, kind, severity, machine_id, backup_id, backup_name, run_id, title, detail, status, created_at, updated_at, resolved_at, notified_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
		a.Fingerprint, a.Kind, a.Severity, a.MachineID, a.BackupID, a.BackupName, a.RunID, a.Title, a.Detail, AlertResolved, nowText(now), nowText(now), nowText(now))
	return err
}

func (s *Store) GetAlert(ctx context.Context, id int64) (Alert, error) {
	a, err := scanAlert(s.db.QueryRowContext(ctx, `SELECT `+alertCols+` FROM alerts a LEFT JOIN machines m ON m.id = a.machine_id WHERE a.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

func (s *Store) SetAlertStatus(ctx context.Context, id int64, status string, now time.Time) error {
	if status != AlertAcknowledged && status != AlertResolved && status != AlertOpen {
		return errors.New("invalid alert status")
	}
	var err error
	switch status {
	case AlertAcknowledged:
		_, err = s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, acknowledged_at = ?, updated_at = ? WHERE id = ? AND status <> ?`, status, nowText(now), nowText(now), id, AlertResolved)
	case AlertResolved:
		_, err = s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, resolved_at = ?, updated_at = ? WHERE id = ?`, status, nowText(now), nowText(now), id)
	default:
		_, err = s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, acknowledged_at = NULL, resolved_at = NULL, updated_at = ? WHERE id = ?`, status, nowText(now), id)
	}
	if err != nil {
		return err
	}
	if _, err := s.GetAlert(ctx, id); err != nil {
		return err
	}
	return nil
}

func (s *Store) ResolveAlert(ctx context.Context, fingerprint string, now time.Time) error {
	info, findErr := scanAlert(s.db.QueryRowContext(ctx, `SELECT `+alertCols+` FROM alerts a LEFT JOIN machines m ON m.id = a.machine_id WHERE a.fingerprint = ?`, fingerprint))
	if findErr != nil && !errors.Is(findErr, sql.ErrNoRows) {
		return findErr
	}
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, resolved_at = ?, updated_at = ? WHERE fingerprint = ? AND status <> ?`, AlertResolved, nowText(now), nowText(now), fingerprint, AlertResolved)
	if err != nil || findErr != nil || info.ID == 0 {
		return err
	}
	if problem := caseProblemForAlertKind(info.Kind); problem != "" {
		active, aerr := s.activeCaseAlertExists(ctx, info.MachineID, info.BackupID, problem, info.ID)
		if aerr == nil && !active {
			_ = s.ResolveCaseProblem(ctx, info.MachineID, info.BackupID, problem, caseReasonForProblem(problem), caseSourceForKind(info.Kind), info.RunID, info.Title, now)
		}
	}
	return nil
}

// ResolveBackupAlerts clears active alerts for a job. A newly opened alert for
// a different run uses ResolveOtherBackupAlerts first.
func (s *Store) ResolveBackupAlerts(ctx context.Context, machineID, backupID, exceptFingerprint string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, resolved_at = ?, updated_at = ? WHERE machine_id = ? AND backup_id = ? AND fingerprint <> ? AND kind IN ('backup_failed','backup_warning','backup_overdue') AND status <> ?`,
		AlertResolved, nowText(now), nowText(now), machineID, backupID, exceptFingerprint, AlertResolved)
	return err
}

// syncRunAlert turns a terminal backup outcome into the job's active alert.
// A clean success resolves prior job alerts instead of creating one.
func (s *Store) syncRunAlert(ctx context.Context, r Run, now time.Time) error {
	name := r.BackupName
	if name == "" {
		name = r.BackupID
	}
	switch r.Status {
	case RunSuccess:
		if err := s.ResolveBackupAlerts(ctx, r.MachineID, r.BackupID, "", now); err != nil {
			return err
		}
		for _, problem := range []string{"backup_failed", "backup_warning", "backup_missed", "backup_abnormality"} {
			_ = s.ResolveCaseProblem(ctx, r.MachineID, r.BackupID, problem, "A successful backup", "backup report", r.ID, "Reported a successful backup.", now)
		}
		if target, err := s.ResolveNotifyTarget(ctx, r.MachineID, r.BackupID); err == nil && shouldNotifyLevel(target.Level, "info") {
			detail := "Backup completed cleanly."
			if r.StorageBytes > 0 {
				detail = "Reported storage: " + bytesFmt(r.StorageBytes) + "."
			}
			return s.RecordResolvedAlert(ctx, Alert{
				Fingerprint: "run:" + r.ID + ":success", Kind: "backup_success", Severity: "info",
				MachineID: r.MachineID, BackupID: r.BackupID, BackupName: name, RunID: r.ID,
				Title: "Backup succeeded: " + name, Detail: detail,
			}, now)
		}
		return nil
	case RunWarning, RunFailed, RunInterrupted:
		kind, severity, title := "backup_failed", "error", "Backup failed"
		if strings.EqualFold(strings.TrimSpace(r.Result), "Fatal") {
			severity = "critical"
		}
		if r.Status == RunWarning {
			kind, severity, title = "backup_warning", "warning", "Backup completed with warnings"
		} else if r.Status == RunInterrupted {
			title = "Backup was interrupted"
		}
		detail := r.ErrorMessage
		if detail == "" && r.Status == RunWarning {
			detail = "Duplicati reported warnings for this run."
			if r.WarningsCount > 0 {
				detail = pluralCount(int(r.WarningsCount), "warning") + " reported."
			}
		}
		if detail == "" {
			detail = "No error text was included in the report."
		}
		fp := "run:" + r.ID + ":" + kind
		if err := s.ResolveBackupAlerts(ctx, r.MachineID, r.BackupID, fp, now); err != nil {
			return err
		}
		// A report closes a missed-backup case, and a failure and warning
		// replace each other's cases. Abnormality cases stay until a clean run.
		_ = s.ResolveCaseProblem(ctx, r.MachineID, r.BackupID, "backup_missed", "A later report", "backup report", r.ID, "A backup report arrived.", now)
		if r.Status == RunWarning {
			_ = s.ResolveCaseProblem(ctx, r.MachineID, r.BackupID, "backup_failed", "A later report", "backup report", r.ID, "A backup report with warnings replaced the failure.", now)
		} else {
			_ = s.ResolveCaseProblem(ctx, r.MachineID, r.BackupID, "backup_warning", "A later report", "backup report", r.ID, "A failed backup report replaced the warning.", now)
		}
		_, _, err := s.RaiseAlert(ctx, Alert{
			Fingerprint: fp, Kind: kind, Severity: severity, MachineID: r.MachineID, BackupID: r.BackupID,
			BackupName: name, RunID: r.ID, Title: title + ": " + name, Detail: detail,
		}, now)
		return err
	}
	return nil
}

func pluralCount(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

type AlertFilter struct {
	IncludeResolved bool
	MachineID       string
	MachineIDs      []string
	Kind            string
	Limit           int
}

func (s *Store) ListAlerts(ctx context.Context, f AlertFilter) ([]Alert, error) {
	var where []string
	var args []any
	if !f.IncludeResolved {
		where = append(where, "a.status <> ?")
		args = append(args, AlertResolved)
	}
	if f.MachineID != "" {
		where = append(where, "a.machine_id = ?")
		args = append(args, f.MachineID)
	}
	if len(f.MachineIDs) > 0 {
		marks := make([]string, len(f.MachineIDs))
		for i, id := range f.MachineIDs {
			marks[i] = "?"
			args = append(args, id)
		}
		where = append(where, "a.machine_id IN ("+strings.Join(marks, ",")+")")
	}
	if f.Kind != "" {
		where = append(where, "a.kind = ?")
		args = append(args, f.Kind)
	}
	q := `SELECT ` + alertCols + ` FROM alerts a LEFT JOIN machines m ON m.id = a.machine_id`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q += ` ORDER BY CASE a.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, a.updated_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) AlertsByIDs(ctx context.Context, ids []int64) (map[int64]Alert, error) {
	out := map[int64]Alert{}
	if len(ids) == 0 {
		return out, nil
	}
	marks := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		marks[i] = "?"
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+alertCols+` FROM alerts a LEFT JOIN machines m ON m.id = a.machine_id WHERE a.id IN (`+strings.Join(marks, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out[a.ID] = a
	}
	return out, rows.Err()
}

func (s *Store) AlertCounts(ctx context.Context) (open, acknowledged int, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM alerts WHERE status <> ? GROUP BY status`, AlertResolved)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return 0, 0, err
		}
		if status == AlertOpen {
			open = n
		} else if status == AlertAcknowledged {
			acknowledged = n
		}
	}
	return open, acknowledged, rows.Err()
}

func (s *Store) ListUnnotifiedAlerts(ctx context.Context, limit int) ([]Alert, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+alertCols+` FROM alerts a LEFT JOIN machines m ON m.id = a.machine_id WHERE a.notified_at IS NULL ORDER BY a.id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) MarkAlertNotified(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET notified_at = ? WHERE id = ?`, nowText(now), id)
	return err
}

// --- per-job and per-machine notification overrides ---

func (s *Store) GetJobRule(ctx context.Context, machineID, backupID string) (JobRule, error) {
	r := JobRule{MachineID: machineID, BackupID: backupID, ToleranceMinutes: 60}
	var updated string
	err := s.db.QueryRowContext(ctx, `SELECT backup_name, notify_mode, email_to, ntfy_topic, modified_files_threshold, duration_alert_percent, schedule_minutes, tolerance_minutes, schedule_days, schedule_time, updated_at FROM job_rules WHERE machine_id = ? AND backup_id = ?`, machineID, backupID).
		Scan(&r.BackupName, &r.NotifyMode, &r.EmailTo, &r.NtfyTopic, &r.ModifiedFilesThreshold, &r.DurationAlertPercent, &r.ScheduleMinutes, &r.ToleranceMinutes, &r.ScheduleDays, &r.ScheduleTime, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err == nil {
		r.UpdatedAt = parseTime(updated)
	}
	return r, err
}

func (s *Store) SetJobRule(ctx context.Context, r JobRule, now time.Time) error {
	r.NotifyMode = normalizeNotifyLevel(r.NotifyMode)
	_, err := s.db.ExecContext(ctx, `INSERT INTO job_rules(machine_id, backup_id, backup_name, notify_mode, email_to, ntfy_topic, modified_files_threshold, duration_alert_percent, schedule_minutes, tolerance_minutes, schedule_days, schedule_time, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(machine_id, backup_id) DO UPDATE SET backup_name = excluded.backup_name, notify_mode = excluded.notify_mode, email_to = excluded.email_to, ntfy_topic = excluded.ntfy_topic, modified_files_threshold = excluded.modified_files_threshold, duration_alert_percent = excluded.duration_alert_percent, schedule_minutes = excluded.schedule_minutes, tolerance_minutes = excluded.tolerance_minutes, schedule_days = excluded.schedule_days, schedule_time = excluded.schedule_time, updated_at = excluded.updated_at`,
		r.MachineID, r.BackupID, r.BackupName, r.NotifyMode, strings.TrimSpace(r.EmailTo), strings.TrimSpace(r.NtfyTopic), r.ModifiedFilesThreshold, r.DurationAlertPercent, r.ScheduleMinutes, r.ToleranceMinutes, strings.TrimSpace(r.ScheduleDays), strings.TrimSpace(r.ScheduleTime), nowText(now))
	return err
}

func (s *Store) ListJobRules(ctx context.Context) ([]JobRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT machine_id, backup_id, backup_name, notify_mode, email_to, ntfy_topic, modified_files_threshold, duration_alert_percent, schedule_minutes, tolerance_minutes, schedule_days, schedule_time, updated_at FROM job_rules`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []JobRule
	for rows.Next() {
		var r JobRule
		var updated string
		if err := rows.Scan(&r.MachineID, &r.BackupID, &r.BackupName, &r.NotifyMode, &r.EmailTo, &r.NtfyTopic, &r.ModifiedFilesThreshold, &r.DurationAlertPercent, &r.ScheduleMinutes, &r.ToleranceMinutes, &r.ScheduleDays, &r.ScheduleTime, &updated); err != nil {
			return nil, err
		}
		r.UpdatedAt = parseTime(updated)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetMachineNotifyRule(ctx context.Context, machineID string) (MachineNotifyRule, error) {
	r := MachineNotifyRule{MachineID: machineID}
	var updated string
	err := s.db.QueryRowContext(ctx, `SELECT notify_level, email_to, ntfy_topic, updated_at FROM machine_notify_rules WHERE machine_id = ?`, machineID).
		Scan(&r.NotifyLevel, &r.EmailTo, &r.NtfyTopic, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err == nil {
		r.UpdatedAt = parseTime(updated)
	}
	return r, err
}

func (s *Store) SetMachineNotifyRule(ctx context.Context, r MachineNotifyRule, now time.Time) error {
	r.NotifyLevel = normalizeNotifyLevel(r.NotifyLevel)
	_, err := s.db.ExecContext(ctx, `INSERT INTO machine_notify_rules(machine_id, notify_level, email_to, ntfy_topic, updated_at) VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(machine_id) DO UPDATE SET notify_level = excluded.notify_level, email_to = excluded.email_to, ntfy_topic = excluded.ntfy_topic, updated_at = excluded.updated_at`,
		r.MachineID, r.NotifyLevel, strings.TrimSpace(r.EmailTo), strings.TrimSpace(r.NtfyTopic), nowText(now))
	return err
}

func (s *Store) GetGroupNotifyRule(ctx context.Context, groupName string) (GroupNotifyRule, error) {
	r := GroupNotifyRule{GroupName: groupName}
	var updated string
	err := s.db.QueryRowContext(ctx, `SELECT notify_level, email_to, ntfy_topic, updated_at FROM group_notify_rules WHERE group_name = ?`, groupName).
		Scan(&r.NotifyLevel, &r.EmailTo, &r.NtfyTopic, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err == nil {
		r.UpdatedAt = parseTime(updated)
	}
	return r, err
}

func (s *Store) SetGroupNotifyRule(ctx context.Context, r GroupNotifyRule, now time.Time) error {
	r.NotifyLevel = normalizeNotifyLevel(r.NotifyLevel)
	_, err := s.db.ExecContext(ctx, `INSERT INTO group_notify_rules(group_name, notify_level, email_to, ntfy_topic, updated_at) VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(group_name) DO UPDATE SET notify_level = excluded.notify_level, email_to = excluded.email_to, ntfy_topic = excluded.ntfy_topic, updated_at = excluded.updated_at`,
		r.GroupName, r.NotifyLevel, strings.TrimSpace(r.EmailTo), strings.TrimSpace(r.NtfyTopic), nowText(now))
	return err
}

// ResolveNotifyTarget applies global defaults, then group, machine and
// backup/job overrides. Empty override fields inherit from the next level.
func (s *Store) ResolveNotifyTarget(ctx context.Context, machineID, backupID string) (NotifyTarget, error) {
	level := NotifyError
	if v, ok, err := s.GetSetting(ctx, "notify.default_level"); err != nil {
		return NotifyTarget{}, err
	} else if ok {
		if n := normalizeNotifyLevel(v); n != "" {
			level = n
		}
	}
	email, _, _ := s.GetSetting(ctx, "notify.email.to")
	ntfy, _, _ := s.GetSetting(ctx, "notify.ntfy.topic")
	target := NotifyTarget{Level: level, EmailTo: email, NtfyTopic: ntfy}
	apply := func(levelValue, emailValue, topicValue string) {
		if n := normalizeNotifyLevel(levelValue); n != "" {
			target.Level = n
		}
		if v := strings.TrimSpace(emailValue); v != "" {
			target.EmailTo = v
		}
		if v := strings.TrimSpace(topicValue); v != "" {
			target.NtfyTopic = v
		}
	}
	if machineID != "" {
		if m, err := s.GetMachine(ctx, machineID); err == nil && strings.TrimSpace(m.GroupName) != "" {
			if rule, err := s.GetGroupNotifyRule(ctx, m.GroupName); err == nil {
				apply(rule.NotifyLevel, rule.EmailTo, rule.NtfyTopic)
			} else {
				return target, err
			}
		}
		if rule, err := s.GetMachineNotifyRule(ctx, machineID); err == nil {
			apply(rule.NotifyLevel, rule.EmailTo, rule.NtfyTopic)
		} else {
			return target, err
		}
	}
	if machineID != "" && backupID != "" {
		if rule, err := s.GetJobRule(ctx, machineID, backupID); err == nil {
			apply(rule.NotifyMode, rule.EmailTo, rule.NtfyTopic)
		} else {
			return target, err
		}
	}
	if target.Level == NotifyOff {
		return target, nil
	}
	if n := normalizeNotifyLevel(target.Level); n != "" {
		target.Level = n
	}
	return target, nil
}

// --- delivery queue ---

type AlertDelivery struct {
	ID             int64
	AlertID        int64
	Event          string
	Channel        string
	Target         string
	Status         string
	Attempts       int
	NextAttemptAt  time.Time
	LastError      string
	CreatedAt      time.Time
	SentAt         *time.Time
	AlertTitle     string
	AlertDetail    string
	Severity       string
	MachineName    string
	BackupName     string
	MachineID      string
	BackupID       string
	Kind           string
	CaseID         int64
	Incident       int
	SourceEventKey string
	SourceID       string
	ResolvedBy     string
	OpenedAt       *time.Time
}

func (s *Store) EnqueueDelivery(ctx context.Context, alertID int64, channel, target string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO alert_deliveries(alert_id, event, channel, target, status, next_attempt_at, created_at) VALUES(?, 'alert', ?, ?, 'pending', ?, ?)`,
		alertID, channel, target, nowText(now), nowText(now))
	return err
}

func (s *Store) EnqueueEventDelivery(ctx context.Context, eventKey, channel, target string, alertID, caseID int64, incident int, title, detail, severity, machineID, machineName, backupID, backupName, kind string, now time.Time, sourceEventKey, sourceID, resolvedBy string, openedAt *time.Time) error {
	var opened any
	if openedAt != nil && !openedAt.IsZero() {
		opened = nowText(*openedAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO alert_deliveries(alert_id, event, channel, target, status, next_attempt_at, created_at, title, detail, severity, machine_id, machine_name, backup_id, backup_name, kind, case_id, incident, source_event_key, source_id, resolved_by, opened_at)
		VALUES(?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		alertID, eventKey, channel, target, nowText(now), nowText(now), title, detail, severity, machineID, machineName, backupID, backupName, kind, caseID, incident, sourceEventKey, sourceID, resolvedBy, opened)
	return err
}

const deliveryCols = `d.id, d.alert_id, d.event, d.channel, d.target, d.status, d.attempts, d.next_attempt_at, d.last_error, d.created_at, d.sent_at,
	COALESCE(NULLIF(d.title, ''), a.title, ''), COALESCE(NULLIF(d.detail, ''), a.detail, ''), COALESCE(NULLIF(d.severity, ''), a.severity, ''),
	COALESCE(NULLIF(d.machine_name, ''), NULLIF(m.alias, ''), m.machine_name, ''), COALESCE(NULLIF(d.backup_name, ''), a.backup_name, ''),
	COALESCE(NULLIF(d.machine_id, ''), a.machine_id, ''), COALESCE(NULLIF(d.backup_id, ''), a.backup_id, ''), COALESCE(NULLIF(d.kind, ''), a.kind, ''), d.case_id, d.incident,
	d.source_event_key, COALESCE(NULLIF(d.source_id, ''), a.run_id, ''), d.resolved_by, d.opened_at`

func scanDelivery(sc interface{ Scan(...any) error }) (AlertDelivery, error) {
	var d AlertDelivery
	var next, created string
	var sent, opened sql.NullString
	err := sc.Scan(&d.ID, &d.AlertID, &d.Event, &d.Channel, &d.Target, &d.Status, &d.Attempts, &next, &d.LastError, &created, &sent, &d.AlertTitle, &d.AlertDetail, &d.Severity, &d.MachineName, &d.BackupName, &d.MachineID, &d.BackupID, &d.Kind, &d.CaseID, &d.Incident, &d.SourceEventKey, &d.SourceID, &d.ResolvedBy, &opened)
	if err != nil {
		return d, err
	}
	d.NextAttemptAt, d.CreatedAt = parseTime(next), parseTime(created)
	d.SentAt = parseTimePtr(sent)
	d.OpenedAt = parseTimePtr(opened)
	return d, nil
}

func (s *Store) DueDeliveries(ctx context.Context, now time.Time, limit int) ([]AlertDelivery, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+deliveryCols+` FROM alert_deliveries d LEFT JOIN alerts a ON a.id = d.alert_id LEFT JOIN machines m ON m.id = COALESCE(NULLIF(d.machine_id, ''), a.machine_id) WHERE d.status = 'pending' AND d.next_attempt_at <= ? ORDER BY d.id LIMIT ?`, nowText(now), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertDelivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) ListDeliveries(ctx context.Context, limit int) ([]AlertDelivery, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+deliveryCols+` FROM alert_deliveries d LEFT JOIN alerts a ON a.id = d.alert_id LEFT JOIN machines m ON m.id = COALESCE(NULLIF(d.machine_id, ''), a.machine_id) ORDER BY d.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertDelivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DeliverySent(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert_deliveries SET status = 'sent', attempts = attempts + 1, sent_at = ?, last_error = '' WHERE id = ?`, nowText(now), id)
	return err
}

func (s *Store) DeliveryFailed(ctx context.Context, id int64, errMsg string, now time.Time, maxAttempts int) error {
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	var attempts int
	if err := s.db.QueryRowContext(ctx, `SELECT attempts FROM alert_deliveries WHERE id = ?`, id).Scan(&attempts); err != nil {
		return err
	}
	attempts++
	status := "pending"
	if attempts >= maxAttempts {
		status = "failed"
	}
	_, err := s.db.ExecContext(ctx, `UPDATE alert_deliveries SET attempts = ?, last_error = ?, status = ?, next_attempt_at = ? WHERE id = ?`,
		attempts, clipRunes(errMsg, 500), status, nowText(now.Add(retryBackoff(attempts))), id)
	return err
}

func retryBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 5 {
		attempt = 5
	}
	return time.Duration(1<<attempt) * time.Minute
}

func (s *Store) RetryDelivery(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert_deliveries SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error = '' WHERE id = ?`, nowText(now), id)
	return err
}

// ClearResolvedAlerts removes resolved alert history (and its delivery rows)
// older than cutoff. Active alerts are never touched.
func (s *Store) ClearResolvedAlerts(ctx context.Context, cutoff time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM alert_deliveries WHERE alert_id IN (SELECT id FROM alerts WHERE status = ? AND updated_at < ?)`, AlertResolved, nowText(cutoff)); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM alerts WHERE status = ? AND updated_at < ?`, AlertResolved, nowText(cutoff))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// ConsecutiveFailedDeliveries counts final failed deliveries for a channel
// since the newest sent delivery. Pending deliveries (still retrying) do not
// break the streak.
func (s *Store) ConsecutiveFailedDeliveries(ctx context.Context, channel string, limit int) (int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT status FROM alert_deliveries WHERE channel = ? ORDER BY id DESC LIMIT ?`, channel, limit)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	failed := 0
	for rows.Next() {
		var status string
		if err := rows.Scan(&status); err != nil {
			return 0, err
		}
		if status == "sent" {
			break
		}
		if status == "failed" {
			failed++
		}
	}
	return failed, rows.Err()
}

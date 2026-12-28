package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type Run struct {
	ID                string
	MachineID         string
	MachineName       string
	BackupID          string
	BackupName        string
	Operation         string
	StartedAt         time.Time
	EndedAt           *time.Time
	Status            string
	Result            string
	ErrorMessage      string
	Phase             string
	Progress          float64
	FilesProcessed    int64
	BytesProcessed    int64
	FilesTotal        int64
	BytesTotal        int64
	CountingFiles     bool
	CurrentFile       string
	CurrentFileOffset int64
	ActiveTransfers   int64
	BackendEvents     int64
	LogEntries        int64
	ModifiedFiles     int64
	StorageBytes      int64
	UploadedBytes     int64
	AvailableVersions []string
	AvailableCount    int64
	DuplicatiVersion  string
	WarningsCount     int64
	ErrorsCount       int64
	Warnings          []string
	Errors            []string
	RecentLogs        []string
	CompletionLogs    []string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

func (r Run) Terminal() bool {
	return r.Status != RunRunning
}

func (r Run) Duration() time.Duration {
	end := r.UpdatedAt
	if r.EndedAt != nil {
		end = *r.EndedAt
	}
	if end.Before(r.StartedAt) {
		return 0
	}
	return end.Sub(r.StartedAt)
}

func (r Run) Logs() []string {
	if len(r.CompletionLogs) > 0 {
		return r.CompletionLogs
	}
	return r.RecentLogs
}

const runSelectFields = `SELECT r.id, r.machine_id, r.backup_id, r.backup_name, r.operation, r.started_at, r.ended_at, r.status, r.result, r.error_message, r.phase, r.progress, r.files_processed, r.bytes_processed, r.files_total, r.bytes_total, r.counting_files, r.current_file, r.current_file_offset, r.active_transfers, r.backend_events, r.log_entries, r.modified_files, r.storage_bytes, r.uploaded_bytes, r.available_versions, r.available_count, r.duplicati_version, r.warnings_count, r.errors_count, r.warnings_json, r.errors_json`
const runSelectTail = `r.created_at, r.updated_at, COALESCE(NULLIF(m.alias, ''), m.machine_name, '') FROM runs r LEFT JOIN machines m ON m.id = r.machine_id`

// runSelect includes the log columns for the detail and ingestion paths.
const runSelect = runSelectFields + `, r.recent_logs, r.completion_logs, ` + runSelectTail

// runSelectList skips the potentially large log columns; list pages and the
// API never display them.
const runSelectList = runSelectFields + `, '[]', '[]', ` + runSelectTail

func scanRun(sc interface{ Scan(...any) error }) (Run, error) {
	var r Run
	var ended sql.NullString
	var started, recent, completion, created, updated string
	var versions, warnings, errorsJSON string
	var counting int
	err := sc.Scan(&r.ID, &r.MachineID, &r.BackupID, &r.BackupName, &r.Operation, &started, &ended, &r.Status, &r.Result, &r.ErrorMessage, &r.Phase, &r.Progress,
		&r.FilesProcessed, &r.BytesProcessed, &r.FilesTotal, &r.BytesTotal, &counting, &r.CurrentFile, &r.CurrentFileOffset, &r.ActiveTransfers, &r.BackendEvents, &r.LogEntries,
		&r.ModifiedFiles, &r.StorageBytes, &r.UploadedBytes, &versions, &r.AvailableCount, &r.DuplicatiVersion, &r.WarningsCount, &r.ErrorsCount, &warnings, &errorsJSON,
		&recent, &completion, &created, &updated, &r.MachineName)
	if err != nil {
		return r, err
	}
	r.StartedAt = parseTime(started)
	r.EndedAt = parseTimePtr(ended)
	r.CountingFiles = counting != 0
	_ = json.Unmarshal([]byte(recent), &r.RecentLogs)
	_ = json.Unmarshal([]byte(completion), &r.CompletionLogs)
	_ = json.Unmarshal([]byte(versions), &r.AvailableVersions)
	_ = json.Unmarshal([]byte(warnings), &r.Warnings)
	_ = json.Unmarshal([]byte(errorsJSON), &r.Errors)
	if r.RecentLogs == nil {
		r.RecentLogs = []string{}
	}
	if r.CompletionLogs == nil {
		r.CompletionLogs = []string{}
	}
	if r.AvailableVersions == nil {
		r.AvailableVersions = []string{}
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	if r.Errors == nil {
		r.Errors = []string{}
	}
	r.CreatedAt, r.UpdatedAt = parseTime(created), parseTime(updated)
	return r, nil
}

func (s *Store) GetRun(ctx context.Context, id string) (Run, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, runSelect+` WHERE r.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) InsertRun(ctx context.Context, r *Run) error {
	recent, _ := json.Marshal(nonNil(r.RecentLogs))
	completion, _ := json.Marshal(nonNil(r.CompletionLogs))
	versions, _ := json.Marshal(nonNil(r.AvailableVersions))
	warnings, _ := json.Marshal(nonNil(r.Warnings))
	errorsJSON, _ := json.Marshal(nonNil(r.Errors))
	counting := 0
	if r.CountingFiles {
		counting = 1
	}
	var ended any
	if r.EndedAt != nil {
		ended = nowText(*r.EndedAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO runs(id, machine_id, backup_id, backup_name, operation, started_at, ended_at, status, result, error_message, phase, progress, files_processed, bytes_processed, files_total, bytes_total, counting_files, current_file, current_file_offset, active_transfers, backend_events, log_entries, modified_files, storage_bytes, uploaded_bytes, available_versions, available_count, duplicati_version, warnings_count, errors_count, warnings_json, errors_json, recent_logs, completion_logs, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.MachineID, r.BackupID, r.BackupName, r.Operation, nowText(r.StartedAt), ended, r.Status, r.Result, r.ErrorMessage, r.Phase, r.Progress,
		r.FilesProcessed, r.BytesProcessed, r.FilesTotal, r.BytesTotal, counting, r.CurrentFile, r.CurrentFileOffset, r.ActiveTransfers, r.BackendEvents, r.LogEntries, r.ModifiedFiles,
		r.StorageBytes, r.UploadedBytes, string(versions), r.AvailableCount, r.DuplicatiVersion, r.WarningsCount, r.ErrorsCount, string(warnings), string(errorsJSON),
		string(recent), string(completion), nowText(r.CreatedAt), nowText(r.UpdatedAt))
	return err
}

func (s *Store) UpdateRun(ctx context.Context, r *Run) error {
	recent, _ := json.Marshal(nonNil(r.RecentLogs))
	completion, _ := json.Marshal(nonNil(r.CompletionLogs))
	versions, _ := json.Marshal(nonNil(r.AvailableVersions))
	warnings, _ := json.Marshal(nonNil(r.Warnings))
	errorsJSON, _ := json.Marshal(nonNil(r.Errors))
	counting := 0
	if r.CountingFiles {
		counting = 1
	}
	var ended any
	if r.EndedAt != nil {
		ended = nowText(*r.EndedAt)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET backup_name = ?, ended_at = ?, status = ?, result = ?, error_message = ?, phase = ?, progress = ?, files_processed = ?, bytes_processed = ?, files_total = ?, bytes_total = ?, counting_files = ?, current_file = ?, current_file_offset = ?, active_transfers = ?, backend_events = ?, log_entries = ?, modified_files = ?, storage_bytes = ?, uploaded_bytes = ?, available_versions = ?, available_count = ?, duplicati_version = ?, warnings_count = ?, errors_count = ?, warnings_json = ?, errors_json = ?, recent_logs = ?, completion_logs = ?, updated_at = ? WHERE id = ?`,
		r.BackupName, ended, r.Status, r.Result, r.ErrorMessage, r.Phase, r.Progress, r.FilesProcessed, r.BytesProcessed, r.FilesTotal, r.BytesTotal, counting,
		r.CurrentFile, r.CurrentFileOffset, r.ActiveTransfers, r.BackendEvents, r.LogEntries, r.ModifiedFiles,
		r.StorageBytes, r.UploadedBytes, string(versions), r.AvailableCount, r.DuplicatiVersion, r.WarningsCount, r.ErrorsCount, string(warnings), string(errorsJSON),
		string(recent), string(completion), nowText(r.UpdatedAt), r.ID)
	return err
}

// DeleteRun removes one console-side run and its alerts/deliveries. Duplicati
// backup data is never touched.
func (s *Store) DeleteRun(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM alert_deliveries WHERE alert_id IN (SELECT id FROM alerts WHERE run_id = ?)`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM alerts WHERE run_id = ?`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM runs WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// DeleteJobHistory removes all console-side history for one backup job on a
// machine: runs, alerts/deliveries, job rules and restore tests. Duplicati
// backup data is never touched.
func (s *Store) DeleteJobHistory(ctx context.Context, machineID, backupID string) (int64, error) {
	if strings.TrimSpace(machineID) == "" || strings.TrimSpace(backupID) == "" {
		return 0, errors.New("machine and backup id are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM alert_deliveries WHERE alert_id IN (SELECT id FROM alerts WHERE machine_id = ? AND backup_id = ?)`, machineID, backupID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM alerts WHERE machine_id = ? AND backup_id = ?`, machineID, backupID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM job_rules WHERE machine_id = ? AND backup_id = ?`, machineID, backupID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM restore_tests WHERE machine_id = ? AND backup_id = ?`, machineID, backupID); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM runs WHERE machine_id = ? AND backup_id = ?`, machineID, backupID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// FindRunNear finds the run for an operation whose start time is within
// tolerance of start. Activity snapshots and completion reports describe the
// same run but serialize BeginTime slightly differently.
func (s *Store) FindRunNear(ctx context.Context, machineID, backupID, operation string, start time.Time, tolerance time.Duration) (Run, error) {
	from := nowText(start.Add(-tolerance))
	to := nowText(start.Add(tolerance))
	r, err := scanRun(s.db.QueryRowContext(ctx, runSelect+` WHERE r.machine_id = ? AND r.backup_id = ? AND r.operation = ? AND r.started_at >= ? AND r.started_at <= ? ORDER BY ABS(julianday(r.started_at) - julianday(?)) LIMIT 1`,
		machineID, backupID, operation, from, to, nowText(start)))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

type RunFilter struct {
	MachineID  string
	MachineIDs []string
	BackupID   string
	BackupIDs  []string
	Status     string
	Search     string
	Sort       string
	Limit      int
	Offset     int
}

func (s *Store) ListRuns(ctx context.Context, f RunFilter) ([]Run, error) {
	var where []string
	var args []any
	if f.MachineID != "" {
		where = append(where, "r.machine_id = ?")
		args = append(args, f.MachineID)
	}
	if len(f.MachineIDs) > 0 {
		marks := make([]string, len(f.MachineIDs))
		for i, id := range f.MachineIDs {
			marks[i] = "?"
			args = append(args, id)
		}
		where = append(where, "r.machine_id IN ("+strings.Join(marks, ",")+")")
	}
	if f.BackupID != "" {
		where = append(where, "r.backup_id = ?")
		args = append(args, f.BackupID)
	}
	if len(f.BackupIDs) > 0 {
		marks := make([]string, len(f.BackupIDs))
		for i, id := range f.BackupIDs {
			marks[i] = "?"
			args = append(args, id)
		}
		where = append(where, "r.backup_id IN ("+strings.Join(marks, ",")+")")
	}
	if f.Status != "" {
		where = append(where, "r.status = ?")
		args = append(args, f.Status)
	}
	if search := strings.ToLower(strings.TrimSpace(f.Search)); search != "" {
		like := "%" + search + "%"
		where = append(where, "(LOWER(r.backup_id) LIKE ? OR LOWER(r.backup_name) LIKE ? OR LOWER(r.machine_id) LIKE ? OR LOWER(COALESCE(NULLIF(m.alias, ''), m.machine_name, '')) LIKE ?)")
		args = append(args, like, like, like, like)
	}
	q := runSelectList
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	order := "r.started_at DESC, r.created_at DESC, r.id DESC"
	switch f.Sort {
	case "oldest":
		order = "r.started_at ASC, r.created_at ASC, r.id ASC"
	case "machine":
		order = "LOWER(COALESCE(NULLIF(m.alias, ''), m.machine_name, r.machine_id)) ASC, r.started_at DESC"
	case "backup":
		order = "LOWER(COALESCE(NULLIF(r.backup_name, ''), r.backup_id)) ASC, r.started_at DESC"
	case "status":
		order = "r.status ASC, r.started_at DESC"
	case "duration":
		order = "CAST((julianday(COALESCE(r.ended_at, r.updated_at)) - julianday(r.started_at)) * 86400 AS INTEGER) DESC, r.started_at DESC"
	case "storage":
		order = "r.storage_bytes DESC, r.started_at DESC"
	case "uploaded":
		order = "r.uploaded_bytes DESC, r.started_at DESC"
	}
	q += " ORDER BY " + order + " LIMIT ? OFFSET ?"
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllRuns pages through every matching run instead of silently stopping at
// ListRuns' 1000-row limit.
func (s *Store) ListAllRuns(ctx context.Context, f RunFilter) ([]Run, error) {
	const pageSize = 1000
	var out []Run
	for {
		f.Limit = pageSize
		f.Offset = len(out)
		page, err := s.ListRuns(ctx, f)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
	}
}

// FleetTotals returns retained-data totals, optionally scoped to a set of
// machines. An empty machineIDs slice means all machines.
func (s *Store) FleetTotals(ctx context.Context, machineIDs []string) (jobs, runs, overdue int, source, storage, uploaded int64, err error) {
	clause := ""
	var idArgs []any
	if len(machineIDs) > 0 {
		marks := make([]string, len(machineIDs))
		for i, id := range machineIDs {
			marks[i] = "?"
			idArgs = append(idArgs, id)
		}
		clause = " WHERE machine_id IN (" + strings.Join(marks, ",") + ")"
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(uploaded_bytes), 0) FROM runs`+clause, idArgs...).Scan(&runs, &uploaded); err != nil {
		return
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT DISTINCT machine_id, backup_id FROM runs`+clause+`)`, idArgs...).Scan(&jobs); err != nil {
		return
	}
	latestQ := `SELECT r.bytes_total, r.storage_bytes FROM runs r
		WHERE r.started_at = (SELECT MAX(r2.started_at) FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id)`
	if len(machineIDs) > 0 {
		marks := make([]string, len(machineIDs))
		for i := range machineIDs {
			marks[i] = "?"
		}
		latestQ += " AND r.machine_id IN (" + strings.Join(marks, ",") + ")"
	}
	rows, err := s.db.QueryContext(ctx, latestQ, idArgs...)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var src, stor int64
		if err = rows.Scan(&src, &stor); err != nil {
			return
		}
		source += src
		storage += stor
	}
	if err = rows.Err(); err != nil {
		return
	}
	alertClause := " WHERE status <> ? AND kind IN ('backup_overdue', 'restore_test_overdue')"
	alertArgs := []any{AlertResolved}
	if len(machineIDs) > 0 {
		marks := make([]string, len(machineIDs))
		for i, id := range machineIDs {
			marks[i] = "?"
			alertArgs = append(alertArgs, id)
		}
		alertClause += " AND machine_id IN (" + strings.Join(marks, ",") + ")"
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts`+alertClause, alertArgs...).Scan(&overdue); err != nil {
		return
	}
	return
}

// LatestJobTotals aggregates the latest reported source/storage size per job,
// total uploaded bytes, and the newest run time. It backs the read API summary.
func (s *Store) LatestJobTotals(ctx context.Context) (jobs int, source, storage, uploaded int64, last time.Time, err error) {
	return s.LatestJobTotalsForMachines(ctx, nil)
}

// LatestJobTotalsForMachines is LatestJobTotals restricted to a machine set.
func (s *Store) LatestJobTotalsForMachines(ctx context.Context, machineIDs []string) (jobs int, source, storage, uploaded int64, last time.Time, err error) {
	clause, idArgs := machineIDClause("r.machine_id", machineIDs)
	q := `SELECT r.bytes_total, r.storage_bytes FROM runs r
		WHERE r.started_at = (SELECT MAX(r2.started_at) FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id)`
	rows, err := s.db.QueryContext(ctx, q+clause, idArgs...)
	if err != nil {
		return 0, 0, 0, 0, time.Time{}, err
	}
	for rows.Next() {
		var src, stor int64
		if err := rows.Scan(&src, &stor); err != nil {
			rows.Close()
			return 0, 0, 0, 0, time.Time{}, err
		}
		source += src
		storage += stor
		jobs++
	}
	if err := rows.Close(); err != nil {
		return 0, 0, 0, 0, time.Time{}, err
	}
	sumClause, sumArgs := machineIDClause("machine_id", machineIDs)
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(uploaded_bytes), 0) FROM runs WHERE 1 = 1`+sumClause, sumArgs...).Scan(&uploaded); err != nil {
		return 0, 0, 0, 0, time.Time{}, err
	}
	var lastText sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(started_at) FROM runs WHERE 1 = 1`+sumClause, sumArgs...).Scan(&lastText); err != nil {
		return 0, 0, 0, 0, time.Time{}, err
	}
	if lastText.Valid {
		last = parseTime(lastText.String)
	}
	return jobs, source, storage, uploaded, last, nil
}

// LatestRunsByMachine returns the newest run for each backup job on a machine.
func (s *Store) LatestRunsByMachine(ctx context.Context, machineID string) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx, runSelectList+` WHERE r.machine_id = ? AND r.started_at = (SELECT MAX(r2.started_at) FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id) ORDER BY r.started_at DESC`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type JobOption struct {
	BackupID   string
	BackupName string
}

func machineIDClause(column string, machineIDs []string) (string, []any) {
	if len(machineIDs) == 0 {
		return "", nil
	}
	marks := make([]string, len(machineIDs))
	args := make([]any, len(machineIDs))
	for i, id := range machineIDs {
		marks[i] = "?"
		args[i] = id
	}
	return " AND " + column + " IN (" + strings.Join(marks, ",") + ")", args
}

// ListJobsForMachines returns the distinct backup jobs for each requested
// machine, newest first.
func (s *Store) ListJobsForMachines(ctx context.Context, machineIDs []string) (map[string][]JobOption, error) {
	if len(machineIDs) == 0 {
		return map[string][]JobOption{}, nil
	}
	q := `SELECT r.machine_id, r.backup_id, r.backup_name FROM runs r
		WHERE r.started_at = (SELECT MAX(r2.started_at) FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id)`
	clause, args := machineIDClause("r.machine_id", machineIDs)
	q += clause + ` GROUP BY r.machine_id, r.backup_id ORDER BY r.machine_id, r.started_at DESC, r.backup_id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]JobOption{}
	for rows.Next() {
		var machineID string
		var j JobOption
		if err := rows.Scan(&machineID, &j.BackupID, &j.BackupName); err != nil {
			return nil, err
		}
		out[machineID] = append(out[machineID], j)
	}
	return out, rows.Err()
}

// ListJobs returns the distinct backup jobs seen for a machine, newest first.
func (s *Store) ListJobs(ctx context.Context, machineID string) ([]JobOption, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.backup_id, r.backup_name FROM runs r
		WHERE r.machine_id = ? AND r.started_at = (SELECT MAX(r2.started_at) FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id)
		GROUP BY r.backup_id ORDER BY r.started_at DESC`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []JobOption
	for rows.Next() {
		var j JobOption
		if err := rows.Scan(&j.BackupID, &j.BackupName); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func runKey(machineID, backupID string) string { return machineID + "\x00" + backupID }

func (s *Store) scanRunMap(ctx context.Context, q string, args ...any) (map[string]Run, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out[runKey(r.MachineID, r.BackupID)] = r
	}
	return out, rows.Err()
}

// LatestRunsByMachines returns the newest run for every backup job on the
// requested machines.
func (s *Store) LatestRunsByMachines(ctx context.Context, machineIDs []string) (map[string]Run, error) {
	if len(machineIDs) == 0 {
		return map[string]Run{}, nil
	}
	q := runSelectList + ` WHERE r.id = (SELECT r2.id FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id ORDER BY r2.started_at DESC, r2.created_at DESC, r2.id DESC LIMIT 1)`
	clause, args := machineIDClause("r.machine_id", machineIDs)
	return s.scanRunMap(ctx, q+clause, args...)
}

// LatestSuccessfulRunsByMachines returns the newest successful run for every
// backup job on the requested machines.
func (s *Store) LatestSuccessfulRunsByMachines(ctx context.Context, machineIDs []string) (map[string]Run, error) {
	if len(machineIDs) == 0 {
		return map[string]Run{}, nil
	}
	q := runSelectList + ` WHERE r.status = ? AND r.id = (SELECT r2.id FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id AND r2.status = ? ORDER BY r2.started_at DESC, r2.created_at DESC, r2.id DESC LIMIT 1)`
	clause, args := machineIDClause("r.machine_id", machineIDs)
	args = append([]any{RunSuccess, RunSuccess}, args...)
	return s.scanRunMap(ctx, q+clause, args...)
}

func (s *Store) LastSuccessfulRun(ctx context.Context, machineID, backupID string) (Run, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, runSelectList+` WHERE r.machine_id = ? AND r.backup_id = ? AND r.status = ? ORDER BY r.started_at DESC LIMIT 1`, machineID, backupID, RunSuccess))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

type RunSummary struct {
	Running    int
	Last24h    int
	Success24h int
	Failed24h  int
}

// RunSummary computes the dashboard counters over all retained runs instead of
// a capped page of rows.
func (s *Store) RunCountsSince(ctx context.Context, since time.Time) (total, success, warning, failed int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status IN (?, ?) THEN 1 ELSE 0 END), 0)
		FROM runs WHERE started_at >= ?`, RunSuccess, RunWarning, RunFailed, RunInterrupted, nowText(since)).Scan(&total, &success, &warning, &failed)
	return
}

func (s *Store) RunCountsSinceMachines(ctx context.Context, since time.Time, machineIDs []string) (total, success, warning, failed int, err error) {
	if len(machineIDs) == 0 {
		return 0, 0, 0, 0, nil
	}
	marks := make([]string, len(machineIDs))
	args := []any{RunSuccess, RunWarning, RunFailed, RunInterrupted, nowText(since)}
	for i, id := range machineIDs {
		marks[i] = "?"
		args = append(args, id)
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status IN (?, ?) THEN 1 ELSE 0 END), 0)
		FROM runs WHERE started_at >= ? AND machine_id IN (`+strings.Join(marks, ",")+`)`, args...).Scan(&total, &success, &warning, &failed)
	return
}

func (s *Store) RunSummary(ctx context.Context, now time.Time) (RunSummary, error) {
	var out RunSummary
	cutoff := nowText(now.Add(-24 * time.Hour))
	err := s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN started_at >= ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN started_at >= ? AND status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN started_at >= ? AND status IN (?, ?) THEN 1 ELSE 0 END), 0)
		FROM runs`, RunRunning, cutoff, cutoff, RunSuccess, cutoff, RunFailed, RunInterrupted).
		Scan(&out.Running, &out.Last24h, &out.Success24h, &out.Failed24h)
	return out, err
}

// RunSummaryForMachines returns the same counters restricted to a machine set.
func (s *Store) RunSummaryForMachines(ctx context.Context, now time.Time, machineIDs []string) (RunSummary, error) {
	var out RunSummary
	if len(machineIDs) == 0 {
		return out, nil
	}
	cutoff := nowText(now.Add(-24 * time.Hour))
	marks := make([]string, len(machineIDs))
	args := []any{RunRunning, cutoff, cutoff, RunSuccess, cutoff, RunFailed, RunInterrupted}
	for i, id := range machineIDs {
		marks[i] = "?"
		args = append(args, id)
	}
	clause := " WHERE machine_id IN (" + strings.Join(marks, ",") + ")"
	err := s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN started_at >= ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN started_at >= ? AND status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN started_at >= ? AND status IN (?, ?) THEN 1 ELSE 0 END), 0)
		FROM runs`+clause, args...).
		Scan(&out.Running, &out.Last24h, &out.Success24h, &out.Failed24h)
	return out, err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

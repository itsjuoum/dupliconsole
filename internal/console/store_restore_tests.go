package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	RestoreTestPassed  = "passed"
	RestoreTestWarning = "warning"
	RestoreTestFailed  = "failed"
)

type RestoreTestBackupRef struct {
	MachineID string `json:"machineId"`
	BackupID  string `json:"backupId"`
}

type RestoreTestPolicy struct {
	ID               int64
	Name             string
	Enabled          bool
	IntervalMinutes  int
	FrequencyMinutes int
	AlertOverdue     bool
	RunOnConnect     bool
	SendFrequency    bool
	Machines         []string
	Backups          []RestoreTestBackupRef
	MachinePattern   string
	BackupPattern    string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

func (p RestoreTestPolicy) HasFilters() bool {
	return len(p.Machines) > 0 || len(p.Backups) > 0 || strings.TrimSpace(p.MachinePattern) != "" || strings.TrimSpace(p.BackupPattern) != ""
}

func (p RestoreTestPolicy) EffectiveFrequencyMinutes() int {
	if p.FrequencyMinutes > 0 {
		return p.FrequencyMinutes
	}
	f := p.IntervalMinutes / 3
	if f < 1 {
		f = 1
	}
	return f
}

func (p RestoreTestPolicy) MatchesMachineOnly(m Machine) bool {
	if len(p.Backups) > 0 || strings.TrimSpace(p.BackupPattern) != "" {
		return false
	}
	if len(p.Machines) > 0 {
		found := false
		for _, id := range p.Machines {
			if id == m.ID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if pat := strings.TrimSpace(p.MachinePattern); pat != "" {
		if !matchesGlobList(pat, m.DisplayName()) && !matchesGlobList(pat, m.MachineName) {
			return false
		}
	}
	return true
}

func (p RestoreTestPolicy) Matches(m Machine, backupID, backupName string) bool {
	if !p.HasFilters() {
		return true
	}
	for _, id := range p.Machines {
		if id == m.ID {
			return true
		}
	}
	for _, ref := range p.Backups {
		if ref.MachineID == m.ID && ref.BackupID == backupID {
			return true
		}
	}
	if pat := strings.TrimSpace(p.MachinePattern); pat != "" {
		if matchesGlobList(pat, m.DisplayName()) || matchesGlobList(pat, m.MachineName) {
			return true
		}
	}
	if pat := strings.TrimSpace(p.BackupPattern); pat != "" {
		if matchesGlobList(pat, backupName) || matchesGlobList(pat, backupID) {
			return true
		}
	}
	return false
}

func matchesGlobList(list, value string) bool {
	if value == "" {
		return false
	}
	for _, part := range strings.Split(list, ",") {
		pat := strings.TrimSpace(part)
		if pat == "" {
			continue
		}
		if globMatch(pat, value) {
			return true
		}
	}
	return false
}

// globMatch matches the whole value with * (any run of characters) and ?
// (one character), case-sensitively, as restore test name patterns do.
func globMatch(pattern, value string) bool {
	p, v := []rune(pattern), []rune(value)
	pi, vi := 0, 0
	star, match := -1, 0
	for vi < len(v) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]) {
			pi++
			vi++
		} else if pi < len(p) && p[pi] == '*' {
			star = pi
			match = vi
			pi++
		} else if star >= 0 {
			pi = star + 1
			match++
			vi = match
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

const restorePolicyCols = `id, name, enabled, interval_minutes, frequency_minutes, alert_overdue, run_on_connect, send_frequency, machines_json, backups_json, machine_pattern, backup_pattern, created_at, updated_at`

func scanRestorePolicy(sc interface{ Scan(...any) error }) (RestoreTestPolicy, error) {
	var p RestoreTestPolicy
	var enabled, alertOverdue, runOnConnect, sendFrequency int
	var machines, backups, created, updated string
	err := sc.Scan(&p.ID, &p.Name, &enabled, &p.IntervalMinutes, &p.FrequencyMinutes, &alertOverdue, &runOnConnect, &sendFrequency, &machines, &backups, &p.MachinePattern, &p.BackupPattern, &created, &updated)
	if err != nil {
		return p, err
	}
	p.Enabled = enabled != 0
	p.AlertOverdue = alertOverdue != 0
	p.RunOnConnect = runOnConnect != 0
	p.SendFrequency = sendFrequency != 0
	_ = json.Unmarshal([]byte(machines), &p.Machines)
	_ = json.Unmarshal([]byte(backups), &p.Backups)
	if p.Machines == nil {
		p.Machines = []string{}
	}
	if p.Backups == nil {
		p.Backups = []RestoreTestBackupRef{}
	}
	p.CreatedAt, p.UpdatedAt = parseTime(created), parseTime(updated)
	return p, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) ListRestoreTestPolicies(ctx context.Context) ([]RestoreTestPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+restorePolicyCols+` FROM restore_test_policies ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RestoreTestPolicy
	for rows.Next() {
		p, err := scanRestorePolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetRestoreTestPolicy(ctx context.Context, id int64) (RestoreTestPolicy, error) {
	p, err := scanRestorePolicy(s.db.QueryRowContext(ctx, `SELECT `+restorePolicyCols+` FROM restore_test_policies WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (s *Store) CreateRestoreTestPolicy(ctx context.Context, p RestoreTestPolicy, now time.Time) (RestoreTestPolicy, error) {
	machines, _ := json.Marshal(nonNil(p.Machines))
	backups := p.Backups
	if backups == nil {
		backups = []RestoreTestBackupRef{}
	}
	backupsJSON, _ := json.Marshal(backups)
	res, err := s.db.ExecContext(ctx, `INSERT INTO restore_test_policies(name, enabled, interval_minutes, frequency_minutes, alert_overdue, run_on_connect, send_frequency, machines_json, backups_json, machine_pattern, backup_pattern, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, boolInt(p.Enabled), p.IntervalMinutes, p.FrequencyMinutes, boolInt(p.AlertOverdue), boolInt(p.RunOnConnect), boolInt(p.SendFrequency),
		string(machines), string(backupsJSON), strings.TrimSpace(p.MachinePattern), strings.TrimSpace(p.BackupPattern), nowText(now), nowText(now))
	if err != nil {
		return RestoreTestPolicy{}, err
	}
	p.ID, _ = res.LastInsertId()
	p.CreatedAt, p.UpdatedAt = now.UTC(), now.UTC()
	return p, nil
}

func (s *Store) UpdateRestoreTestPolicy(ctx context.Context, p RestoreTestPolicy, now time.Time) error {
	machines, _ := json.Marshal(nonNil(p.Machines))
	backups := p.Backups
	if backups == nil {
		backups = []RestoreTestBackupRef{}
	}
	backupsJSON, _ := json.Marshal(backups)
	res, err := s.db.ExecContext(ctx, `UPDATE restore_test_policies SET name = ?, enabled = ?, interval_minutes = ?, frequency_minutes = ?, alert_overdue = ?, run_on_connect = ?, send_frequency = ?, machines_json = ?, backups_json = ?, machine_pattern = ?, backup_pattern = ?, updated_at = ? WHERE id = ?`,
		p.Name, boolInt(p.Enabled), p.IntervalMinutes, p.FrequencyMinutes, boolInt(p.AlertOverdue), boolInt(p.RunOnConnect), boolInt(p.SendFrequency),
		string(machines), string(backupsJSON), strings.TrimSpace(p.MachinePattern), strings.TrimSpace(p.BackupPattern), nowText(now), p.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteRestoreTestPolicy(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM restore_test_policies WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func matchRestorePolicy(policies []RestoreTestPolicy, m Machine, backupID, backupName string) *RestoreTestPolicy {
	for i := range policies {
		if !policies[i].Enabled || !policies[i].HasFilters() {
			continue
		}
		if policies[i].Matches(m, backupID, backupName) {
			return &policies[i]
		}
	}
	for i := range policies {
		if !policies[i].Enabled || policies[i].HasFilters() {
			continue
		}
		return &policies[i]
	}
	return nil
}

// RestoreTestJobStatus is the restore test state of one backup job.
type RestoreTestJobStatus struct {
	BackupID   string
	BackupName string
	Policy     *RestoreTestPolicy
	LastTest   *RestoreTest
	LastPassAt *time.Time
	FirstSeen  time.Time
	DueAt      *time.Time
	Overdue    bool
}

func buildRestoreTestStatus(policies []RestoreTestPolicy, m Machine, backupID, backupName string, lastTest *RestoreTest, lastPassAt *time.Time, first time.Time, now time.Time) RestoreTestJobStatus {
	st := RestoreTestJobStatus{
		BackupID: backupID, BackupName: defaultString(backupName, backupID),
		Policy:   matchRestorePolicy(policies, m, backupID, backupName),
		LastTest: lastTest, LastPassAt: lastPassAt,
	}
	if first.IsZero() {
		first = m.CreatedAt
	}
	if first.IsZero() {
		first = now
	}
	st.FirstSeen = first
	if st.Policy != nil {
		base := first
		if st.LastPassAt != nil {
			base = *st.LastPassAt
		}
		due := base.Add(time.Duration(st.Policy.IntervalMinutes) * time.Minute)
		st.DueAt = &due
		st.Overdue = now.After(due)
	}
	return st
}

func (s *Store) restoreStatusWithPolicies(ctx context.Context, policies []RestoreTestPolicy, m Machine, backupID, backupName string, now time.Time) (RestoreTestJobStatus, error) {
	var lastTest *RestoreTest
	if last, err := s.LatestRestoreTest(ctx, m.ID, backupID); err == nil {
		lastTest = &last
	} else if !errors.Is(err, ErrNotFound) {
		return RestoreTestJobStatus{}, err
	}
	var lastPassAt *time.Time
	if pass, err := s.LatestPassingRestoreTest(ctx, m.ID, backupID); err == nil {
		at := pass.EndedAt
		lastPassAt = &at
	} else if !errors.Is(err, ErrNotFound) {
		return RestoreTestJobStatus{}, err
	}
	first, err := s.FirstBackupSeen(ctx, m.ID, backupID)
	if err != nil {
		return RestoreTestJobStatus{}, err
	}
	return buildRestoreTestStatus(policies, m, backupID, backupName, lastTest, lastPassAt, first, now), nil
}

func (s *Store) restoreTestsByMachines(ctx context.Context, machineIDs []string, statuses []string) (map[string]*RestoreTest, error) {
	q := `SELECT ` + restoreTestCols + restoreTestFrom + ` WHERE rt.id = (SELECT rt2.id FROM restore_tests rt2 WHERE rt2.machine_id = rt.machine_id AND rt2.backup_id = rt.backup_id`
	var args []any
	if len(statuses) > 0 {
		marks := make([]string, len(statuses))
		for i, status := range statuses {
			marks[i] = "?"
			args = append(args, status)
		}
		q += ` AND rt2.status IN (` + strings.Join(marks, ",") + `)`
	}
	q += ` ORDER BY rt2.ended_at DESC, rt2.id DESC LIMIT 1)`
	clause, idArgs := machineIDClause("rt.machine_id", machineIDs)
	q += clause
	args = append(args, idArgs...)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*RestoreTest{}
	for rows.Next() {
		r, err := scanRestoreTest(rows)
		if err != nil {
			return nil, err
		}
		copy := r
		out[runKey(r.MachineID, r.BackupID)] = &copy
	}
	return out, rows.Err()
}

func (s *Store) firstBackupSeenByMachines(ctx context.Context, machineIDs []string) (map[string]time.Time, error) {
	q := `SELECT machine_id, backup_id, MIN(started_at) FROM runs WHERE 1 = 1`
	clause, args := machineIDClause("machine_id", machineIDs)
	q += clause + ` GROUP BY machine_id, backup_id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var machineID, backupID string
		var raw sql.NullString
		if err := rows.Scan(&machineID, &backupID, &raw); err != nil {
			return nil, err
		}
		if raw.Valid && raw.String != "" {
			out[runKey(machineID, backupID)] = parseTime(raw.String)
		}
	}
	return out, rows.Err()
}

// RestoreTestStatusesForMachines batches restore policy matching and test
// lookups for a fleet list so each job does not issue separate queries.
func (s *Store) RestoreTestStatusesForMachines(ctx context.Context, machines []Machine, now time.Time) (map[string][]RestoreTestJobStatus, error) {
	out := map[string][]RestoreTestJobStatus{}
	if len(machines) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(machines))
	for _, m := range machines {
		ids = append(ids, m.ID)
	}
	policies, err := s.ListRestoreTestPolicies(ctx)
	if err != nil {
		return nil, err
	}
	jobs, err := s.ListJobsForMachines(ctx, ids)
	if err != nil {
		return nil, err
	}
	latest, err := s.restoreTestsByMachines(ctx, ids, nil)
	if err != nil {
		return nil, err
	}
	passing, err := s.restoreTestsByMachines(ctx, ids, []string{RestoreTestPassed, RestoreTestWarning})
	if err != nil {
		return nil, err
	}
	firstSeen, err := s.firstBackupSeenByMachines(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, m := range machines {
		statuses := make([]RestoreTestJobStatus, 0, len(jobs[m.ID]))
		for _, j := range jobs[m.ID] {
			key := runKey(m.ID, j.BackupID)
			var lastPass *time.Time
			if pass := passing[key]; pass != nil {
				at := pass.EndedAt
				lastPass = &at
			}
			statuses = append(statuses, buildRestoreTestStatus(policies, m, j.BackupID, j.BackupName, latest[key], lastPass, firstSeen[key], now))
		}
		out[m.ID] = statuses
	}
	return out, nil
}

func (s *Store) RestoreTestStatusesForMachine(ctx context.Context, m Machine, now time.Time) ([]RestoreTestJobStatus, error) {
	policies, err := s.ListRestoreTestPolicies(ctx)
	if err != nil {
		return nil, err
	}
	jobs, err := s.ListJobs(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	out := make([]RestoreTestJobStatus, 0, len(jobs))
	for _, j := range jobs {
		st, err := s.restoreStatusWithPolicies(ctx, policies, m, j.BackupID, j.BackupName, now)
		if err != nil {
			return nil, err
		}
		st.BackupName = defaultString(j.BackupName, j.BackupID)
		out = append(out, st)
	}
	return out, nil
}

func (s *Store) RestoreTestStatus(ctx context.Context, m Machine, backupID, backupName string, now time.Time) (RestoreTestJobStatus, error) {
	policies, err := s.ListRestoreTestPolicies(ctx)
	if err != nil {
		return RestoreTestJobStatus{}, err
	}
	return s.restoreStatusWithPolicies(ctx, policies, m, backupID, backupName, now)
}

func RestoreTestIntervalsForMachine(ctx context.Context, store *Store, m Machine) (string, error) {
	policies, err := store.ListRestoreTestPolicies(ctx)
	if err != nil {
		return "", err
	}
	jobs, err := store.ListJobs(ctx, m.ID)
	if err != nil {
		return "", err
	}
	defaultFound := false
	defaultValue := ""
	for _, p := range policies {
		if !p.Enabled || !p.SendFrequency || !p.MatchesMachineOnly(m) {
			continue
		}
		defaultFound = true
		defaultValue = fmt.Sprintf("%ds", p.EffectiveFrequencyMinutes()*60)
		break
	}
	intervals := map[string]string{}
	if defaultFound {
		intervals[""] = defaultValue
	}
	for _, j := range jobs {
		p := matchRestorePolicy(policies, m, j.BackupID, j.BackupName)
		if p == nil {
			if defaultFound {
				intervals[j.BackupID] = "0s"
			}
			continue
		}
		if p.SendFrequency {
			intervals[j.BackupID] = fmt.Sprintf("%ds", p.EffectiveFrequencyMinutes()*60)
		} else if defaultFound {
			intervals[j.BackupID] = "0s"
		}
	}
	if len(intervals) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(intervals)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// --- restore test results ---

type RestoreTest struct {
	ID                   string
	MachineID            string
	BackupID             string
	BackupName           string
	StartedAt            time.Time
	EndedAt              time.Time
	Status               string
	Result               string
	Mode                 string
	TestedVersion        int64
	Seed                 int64
	FilesTested          int64
	FilesPassed          int64
	FilesFailed          int64
	FilesSkipped         int64
	BytesRestored        int64
	BytesDownloaded      int64
	RemoteVolumes        int64
	DatabaseRecreated    bool
	StoppedEarly         bool
	ErrorMessage         string
	Warnings             []string
	Errors               []string
	FailuresJSON         string
	SourceDifferenceJSON string
	Logs                 []string
	ReportJSON           string
	CreatedAt            time.Time
	MachineName          string
}

const restoreTestCols = `rt.id, rt.machine_id, rt.backup_id, rt.backup_name, rt.started_at, rt.ended_at, rt.status, rt.result, rt.mode, rt.tested_version, rt.seed, rt.files_tested, rt.files_passed, rt.files_failed, rt.files_skipped, rt.bytes_restored, rt.bytes_downloaded, rt.remote_volumes, rt.database_recreated, rt.stopped_early, rt.error_message, rt.warnings_json, rt.errors_json, rt.failures_json, rt.source_diff_json, rt.logs_json, rt.report_json, rt.created_at, COALESCE(NULLIF(m.alias, ''), m.machine_name, '')`
const restoreTestFrom = ` FROM restore_tests rt LEFT JOIN machines m ON m.id = rt.machine_id`

func scanRestoreTest(sc interface{ Scan(...any) error }) (RestoreTest, error) {
	var r RestoreTest
	var started, ended, warnings, errorsJSON, logs, created string
	var recreated, stopped int
	err := sc.Scan(&r.ID, &r.MachineID, &r.BackupID, &r.BackupName, &started, &ended, &r.Status, &r.Result, &r.Mode, &r.TestedVersion, &r.Seed,
		&r.FilesTested, &r.FilesPassed, &r.FilesFailed, &r.FilesSkipped, &r.BytesRestored, &r.BytesDownloaded, &r.RemoteVolumes,
		&recreated, &stopped, &r.ErrorMessage, &warnings, &errorsJSON, &r.FailuresJSON, &r.SourceDifferenceJSON, &logs, &r.ReportJSON, &created, &r.MachineName)
	if err != nil {
		return r, err
	}
	r.StartedAt, r.EndedAt, r.CreatedAt = parseTime(started), parseTime(ended), parseTime(created)
	r.DatabaseRecreated, r.StoppedEarly = recreated != 0, stopped != 0
	_ = json.Unmarshal([]byte(warnings), &r.Warnings)
	_ = json.Unmarshal([]byte(errorsJSON), &r.Errors)
	_ = json.Unmarshal([]byte(logs), &r.Logs)
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	if r.Errors == nil {
		r.Errors = []string{}
	}
	if r.Logs == nil {
		r.Logs = []string{}
	}
	return r, nil
}

func (s *Store) InsertRestoreTest(ctx context.Context, r RestoreTest, now time.Time) (bool, error) {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	warnings, _ := json.Marshal(nonNil(r.Warnings))
	errorsJSON, _ := json.Marshal(nonNil(r.Errors))
	logs, _ := json.Marshal(nonNil(r.Logs))
	if strings.TrimSpace(r.FailuresJSON) == "" {
		r.FailuresJSON = "[]"
	}
	if strings.TrimSpace(r.SourceDifferenceJSON) == "" {
		r.SourceDifferenceJSON = "[]"
	}
	if strings.TrimSpace(r.ReportJSON) == "" {
		r.ReportJSON = "{}"
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO restore_tests(id, machine_id, backup_id, backup_name, started_at, ended_at, status, result, mode, tested_version, seed, files_tested, files_passed, files_failed, files_skipped, bytes_restored, bytes_downloaded, remote_volumes, database_recreated, stopped_early, error_message, warnings_json, errors_json, failures_json, source_diff_json, logs_json, report_json, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.MachineID, r.BackupID, r.BackupName, nowText(r.StartedAt), nowText(r.EndedAt), r.Status, r.Result, r.Mode, r.TestedVersion, r.Seed,
		r.FilesTested, r.FilesPassed, r.FilesFailed, r.FilesSkipped, r.BytesRestored, r.BytesDownloaded, r.RemoteVolumes,
		boolInt(r.DatabaseRecreated), boolInt(r.StoppedEarly), r.ErrorMessage, string(warnings), string(errorsJSON), r.FailuresJSON, r.SourceDifferenceJSON, string(logs), r.ReportJSON, nowText(r.CreatedAt))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) GetRestoreTest(ctx context.Context, id string) (RestoreTest, error) {
	r, err := scanRestoreTest(s.db.QueryRowContext(ctx, `SELECT `+restoreTestCols+restoreTestFrom+` WHERE rt.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) ListRestoreTests(ctx context.Context, machineID, backupID string, limit int) ([]RestoreTest, error) {
	var where []string
	var args []any
	if machineID != "" {
		where = append(where, "rt.machine_id = ?")
		args = append(args, machineID)
	}
	if backupID != "" {
		where = append(where, "rt.backup_id = ?")
		args = append(args, backupID)
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + restoreTestCols + restoreTestFrom
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY rt.ended_at DESC, rt.created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RestoreTest
	for rows.Next() {
		r, err := scanRestoreTest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) LatestRestoreTest(ctx context.Context, machineID, backupID string) (RestoreTest, error) {
	r, err := scanRestoreTest(s.db.QueryRowContext(ctx, `SELECT `+restoreTestCols+restoreTestFrom+` WHERE rt.machine_id = ? AND rt.backup_id = ? ORDER BY rt.ended_at DESC LIMIT 1`, machineID, backupID))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) LatestPassingRestoreTest(ctx context.Context, machineID, backupID string) (RestoreTest, error) {
	r, err := scanRestoreTest(s.db.QueryRowContext(ctx, `SELECT `+restoreTestCols+restoreTestFrom+` WHERE rt.machine_id = ? AND rt.backup_id = ? AND rt.status IN (?, ?) ORDER BY rt.ended_at DESC LIMIT 1`, machineID, backupID, RestoreTestPassed, RestoreTestWarning))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) FirstBackupSeen(ctx context.Context, machineID, backupID string) (time.Time, error) {
	var ts sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT MIN(started_at) FROM runs WHERE machine_id = ? AND backup_id = ?`, machineID, backupID).Scan(&ts); err != nil {
		return time.Time{}, err
	}
	if !ts.Valid || ts.String == "" {
		return time.Time{}, nil
	}
	return parseTime(ts.String), nil
}

func (s *Store) LatestBackupReportTime(ctx context.Context, machineID, backupID string) (time.Time, error) {
	var ts sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(COALESCE(ended_at, updated_at, started_at)) FROM runs WHERE machine_id = ? AND backup_id = ?`, machineID, backupID).Scan(&ts); err != nil {
		return time.Time{}, err
	}
	if !ts.Valid || ts.String == "" {
		return time.Time{}, nil
	}
	return parseTime(ts.String), nil
}

func (s *Store) ResolveRestoreTestAlerts(ctx context.Context, machineID, backupID string, kinds []string, exceptFingerprint string, now time.Time) error {
	if len(kinds) == 0 {
		return nil
	}
	args := []any{AlertResolved, nowText(now), nowText(now), machineID, backupID, exceptFingerprint, AlertResolved}
	marks := make([]string, len(kinds))
	for i, k := range kinds {
		marks[i] = "?"
		args = append(args, k)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, resolved_at = ?, updated_at = ?
		WHERE machine_id = ? AND backup_id = ? AND fingerprint <> ? AND status <> ? AND kind IN (`+strings.Join(marks, ",")+`)`, args...)
	return err
}

func (s *Store) ResolveRestoreOverdueAlerts(ctx context.Context, machineID, backupID, exceptFingerprint string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET status = ?, resolved_at = ?, updated_at = ?
		WHERE machine_id = ? AND backup_id = ? AND fingerprint <> ? AND status <> ? AND kind = 'restore_test_overdue'`,
		AlertResolved, nowText(now), nowText(now), machineID, backupID, exceptFingerprint, AlertResolved)
	return err
}

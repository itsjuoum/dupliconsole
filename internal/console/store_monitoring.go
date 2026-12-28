package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"time"
)

type MonitoringProfile struct {
	ID               int64
	Name             string
	Kind             string
	Enabled          bool
	LearningReports  int
	ThresholdPercent int
	Tolerance        int
	Machines         []string
	Backups          []RestoreTestBackupRef
	MachinePattern   string
	BackupPattern    string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

func (p MonitoringProfile) HasFilters() bool {
	return len(p.Machines) > 0 || len(p.Backups) > 0 || strings.TrimSpace(p.MachinePattern) != "" || strings.TrimSpace(p.BackupPattern) != ""
}

func (p MonitoringProfile) Matches(m Machine, backupID, backupName string) bool {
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

const monitoringProfileCols = `id, name, kind, enabled, learning_reports, threshold_percent, tolerance, machines_json, backups_json, machine_pattern, backup_pattern, created_at, updated_at`

func scanMonitoringProfile(sc interface{ Scan(...any) error }) (MonitoringProfile, error) {
	var p MonitoringProfile
	var enabled int
	var machines, backups, created, updated string
	err := sc.Scan(&p.ID, &p.Name, &p.Kind, &enabled, &p.LearningReports, &p.ThresholdPercent, &p.Tolerance, &machines, &backups, &p.MachinePattern, &p.BackupPattern, &created, &updated)
	if err != nil {
		return p, err
	}
	p.Enabled = enabled != 0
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

func (s *Store) ListMonitoringProfiles(ctx context.Context) ([]MonitoringProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+monitoringProfileCols+` FROM monitoring_profiles ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MonitoringProfile
	for rows.Next() {
		p, err := scanMonitoringProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetMonitoringProfile(ctx context.Context, id int64) (MonitoringProfile, error) {
	p, err := scanMonitoringProfile(s.db.QueryRowContext(ctx, `SELECT `+monitoringProfileCols+` FROM monitoring_profiles WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (s *Store) CreateMonitoringProfile(ctx context.Context, p MonitoringProfile, now time.Time) (MonitoringProfile, error) {
	machines, _ := json.Marshal(nonNil(p.Machines))
	backups := p.Backups
	if backups == nil {
		backups = []RestoreTestBackupRef{}
	}
	backupsJSON, _ := json.Marshal(backups)
	res, err := s.db.ExecContext(ctx, `INSERT INTO monitoring_profiles(name, kind, enabled, learning_reports, threshold_percent, tolerance, machines_json, backups_json, machine_pattern, backup_pattern, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.Kind, boolInt(p.Enabled), p.LearningReports, p.ThresholdPercent, p.Tolerance, string(machines), string(backupsJSON), strings.TrimSpace(p.MachinePattern), strings.TrimSpace(p.BackupPattern), nowText(now), nowText(now))
	if err != nil {
		return MonitoringProfile{}, err
	}
	p.ID, _ = res.LastInsertId()
	p.CreatedAt, p.UpdatedAt = now.UTC(), now.UTC()
	return p, nil
}

func (s *Store) UpdateMonitoringProfile(ctx context.Context, p MonitoringProfile, now time.Time) error {
	machines, _ := json.Marshal(nonNil(p.Machines))
	backups := p.Backups
	if backups == nil {
		backups = []RestoreTestBackupRef{}
	}
	backupsJSON, _ := json.Marshal(backups)
	res, err := s.db.ExecContext(ctx, `UPDATE monitoring_profiles SET name = ?, kind = ?, enabled = ?, learning_reports = ?, threshold_percent = ?, tolerance = ?, machines_json = ?, backups_json = ?, machine_pattern = ?, backup_pattern = ?, updated_at = ? WHERE id = ?`,
		p.Name, p.Kind, boolInt(p.Enabled), p.LearningReports, p.ThresholdPercent, p.Tolerance, string(machines), string(backupsJSON), strings.TrimSpace(p.MachinePattern), strings.TrimSpace(p.BackupPattern), nowText(now), p.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteMonitoringProfile(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM monitoring_profiles WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MonitoringRuns returns up to limit terminal backup runs for a job,
// oldest first, without log blobs.
func (s *Store) MonitoringRuns(ctx context.Context, machineID, backupID string, limit int) ([]Run, error) {
	if limit <= 0 || limit > 200 {
		limit = 112
	}
	rows, err := s.db.QueryContext(ctx, runSelectList+` WHERE r.machine_id = ? AND r.backup_id = ? AND r.status <> ? AND LOWER(COALESCE(r.operation, '')) IN ('', 'backup') ORDER BY r.started_at DESC, r.created_at DESC LIMIT ?`,
		machineID, backupID, RunRunning, limit)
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

type monitorSample struct {
	At    time.Time
	Value float64
	Label string
	RunID string
}

type monitorJudgement struct {
	Sample   monitorSample
	Expected float64
	Low      float64
	High     float64
	Learning bool
	Flagged  bool
	NewLevel bool
	Verdict  string
	SlowSum  float64
}

type monitorAnalysis struct {
	Kind      string
	Points    []monitorJudgement
	Judged    int
	Flagged   int
	HasData   bool
	SlowLimit float64
}

func medianSorted(sorted []float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

func medianValue(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	s := append([]float64(nil), values...)
	sort.Float64s(s)
	return medianSorted(s)
}

func monitorLimit(kind string, baseline []float64, thresholdPct, tolerance int) (expected, low, high float64) {
	if len(baseline) == 0 {
		return 0, 0, 0
	}
	expected = medianValue(baseline)
	if thresholdPct < 1 {
		thresholdPct = 1
	}
	if thresholdPct > 99 {
		thresholdPct = 99
	}
	if tolerance < 1 {
		tolerance = 1
	}
	if tolerance > 10 {
		tolerance = 10
	}
	logs := make([]float64, len(baseline))
	for i, v := range baseline {
		base := v
		if kind == "missed" {
			base = math.Max(v, 60)
		} else {
			base = math.Max(v, 0) + 1
		}
		logs[i] = math.Log10(math.Max(base, 1))
	}
	sort.Float64s(logs)
	medLog := medianSorted(logs)
	dev := make([]float64, len(logs))
	for i, l := range logs {
		dev[i] = math.Abs(l - medLog)
	}
	sort.Float64s(dev)
	sigma := 1.4826 * medianSorted(dev)
	minSigma := math.Log10(1 + float64(thresholdPct)/100)
	if sigma < minSigma {
		sigma = minSigma
	}
	lowLog := medLog - float64(tolerance)*sigma
	highLog := medLog + float64(tolerance)*sigma
	if kind == "missed" {
		low = 0
		high = math.Pow(10, highLog)
		return expected, low, high
	}
	low = math.Pow(10, lowLog) - 1
	if low < 0 {
		low = 0
	}
	high = math.Pow(10, highLog) - 1
	return expected, low, high
}

func analyseMonitoring(kind string, samples []monitorSample, learning, thresholdPct, tolerance int) monitorAnalysis {
	out := monitorAnalysis{Kind: kind, HasData: len(samples) > 0, SlowLimit: 2 * float64(tolerance)}
	if len(samples) == 0 {
		return out
	}
	if learning < 3 {
		learning = 3
	}
	if learning > 100 {
		learning = 100
	}
	baseline := make([]monitorSample, 0, 56)
	lastDir := 0
	streak := 0
	slowSum := 0.0
	for i, sample := range samples {
		point := monitorJudgement{Sample: sample, Learning: i < learning, Verdict: "learning"}
		if i < learning {
			point.Expected = sample.Value
			point.Low, point.High = sample.Value, sample.Value
			out.Points = append(out.Points, point)
			baseline = append(baseline, sample)
			if len(baseline) > 56 {
				baseline = baseline[len(baseline)-56:]
			}
			continue
		}
		if len(baseline) == 0 {
			point.Learning = true
			out.Points = append(out.Points, point)
			baseline = append(baseline, sample)
			continue
		}
		values := make([]float64, len(baseline))
		for j := range baseline {
			values[j] = baseline[j].Value
		}
		expected, low, high := monitorLimit(kind, values, thresholdPct, tolerance)
		point.Expected, point.Low, point.High = expected, low, high
		value := sample.Value
		dir := 0
		diff := math.Abs(value - expected)
		minChange := true
		switch kind {
		case "modified_files":
			minChange = diff >= 2
		case "duration":
			minChange = diff >= 60
		}
		if minChange {
			if kind == "missed" {
				if value > high {
					dir = 1
				}
			} else if value > high {
				dir = 1
			} else if value < low {
				dir = -1
			}
		}
		out.Judged++
		point.Verdict = "normal"
		if dir != 0 {
			if dir == lastDir {
				streak++
			} else {
				lastDir = dir
				streak = 1
			}
			point.Flagged = true
			if dir > 0 {
				point.Verdict = "above"
			} else {
				point.Verdict = "below"
			}
			if streak >= 3 {
				point.NewLevel = true
				point.Verdict = "new_level"
				// Treat the three reports as the new normal level.
				start := i - 2
				if start < 0 {
					start = 0
				}
				baseline = append([]monitorSample(nil), samples[start:i+1]...)
				lastDir, streak = 0, 0
			}
		} else {
			lastDir, streak = 0, 0
		}
		if kind == "duration" && expected > 0 {
			units := (value - expected) / expected / (math.Max(float64(thresholdPct), 1) / 100)
			slowSum += units
			if slowSum < 0 {
				slowSum = 0
			}
			if slowSum >= out.SlowLimit {
				if !point.Flagged {
					point.Flagged = true
					point.Verdict = "slow_increase"
				}
				slowSum = 0
			}
			point.SlowSum = slowSum
		}
		if point.Flagged {
			out.Flagged++
		}
		out.Points = append(out.Points, point)
		if !point.NewLevel {
			baseline = append(baseline, sample)
			if len(baseline) > 56 {
				baseline = baseline[len(baseline)-56:]
			}
		}
	}
	return out
}

func buildMonitoringSamples(kind string, runs []Run) []monitorSample {
	var out []monitorSample
	switch kind {
	case "missed":
		var prev *Run
		for i := range runs {
			r := runs[i]
			if prev != nil {
				gap := r.StartedAt.Sub(prev.StartedAt).Seconds()
				if gap > 0 {
					out = append(out, monitorSample{At: r.StartedAt, Value: gap, Label: r.StartedAt.UTC().Format("2 Jan 15:04"), RunID: r.ID})
				}
			}
			rr := r
			prev = &rr
		}
	case "modified_files":
		for _, r := range runs {
			if r.Status != RunSuccess && r.Status != RunWarning {
				continue
			}
			out = append(out, monitorSample{At: r.StartedAt, Value: float64(r.ModifiedFiles), Label: r.StartedAt.UTC().Format("2 Jan 15:04"), RunID: r.ID})
		}
	case "duration":
		for _, r := range runs {
			if r.Status != RunSuccess && r.Status != RunWarning {
				continue
			}
			d := r.Duration().Seconds()
			if d <= 0 {
				continue
			}
			out = append(out, monitorSample{At: r.StartedAt, Value: d, Label: r.StartedAt.UTC().Format("2 Jan 15:04"), RunID: r.ID})
		}
	}
	return out
}

func monitorFormatValue(kind string, v float64) string {
	switch kind {
	case "modified_files":
		return pluralCount(int(math.Round(v)), "file")
	case "missed":
		return durationShort(time.Duration(v * float64(time.Second)))
	default:
		return durationShort(time.Duration(v * float64(time.Second)))
	}
}

func monitorKindLabel(kind string) string {
	switch kind {
	case "missed":
		return "Backup was missed"
	case "modified_files":
		return "Number of modified files"
	case "duration":
		return "Backup duration"
	default:
		return categoryTitle(kind)
	}
}

func (s *Store) monitoringJobsForProfile(ctx context.Context, p MonitoringProfile, machines []Machine) []struct {
	Machine    Machine
	BackupID   string
	BackupName string
} {
	var out []struct {
		Machine    Machine
		BackupID   string
		BackupName string
	}
	for _, m := range machines {
		if m.Status != StatusActive {
			continue
		}
		jobs, err := s.ListJobs(ctx, m.ID)
		if err != nil {
			continue
		}
		for _, j := range jobs {
			name := defaultString(j.BackupName, j.BackupID)
			if p.Matches(m, j.BackupID, name) {
				out = append(out, struct {
					Machine    Machine
					BackupID   string
					BackupName string
				}{m, j.BackupID, name})
			}
		}
	}
	return out
}

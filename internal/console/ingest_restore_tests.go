package console

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type restoreTestReport struct {
	MainOperation           string          `json:"MainOperation"`
	ParsedResult            string          `json:"ParsedResult"`
	BeginTime               string          `json:"BeginTime"`
	EndTime                 string          `json:"EndTime"`
	Duration                string          `json:"Duration"`
	Mode                    string          `json:"Mode"`
	Version                 int64           `json:"Version"`
	Seed                    int64           `json:"Seed"`
	FilesTested             int64           `json:"FilesTested"`
	FilesPassed             int64           `json:"FilesPassed"`
	FilesFailed             int64           `json:"FilesFailed"`
	FilesSkipped            int64           `json:"FilesSkipped"`
	BytesRestored           int64           `json:"BytesRestored"`
	BytesDownloaded         int64           `json:"BytesDownloaded"`
	RemoteVolumesDownloaded int64           `json:"RemoteVolumesDownloaded"`
	DatabaseRecreated       bool            `json:"DatabaseRecreated"`
	Budget                  *restoreBudget  `json:"Budget"`
	Failures                json.RawMessage `json:"Failures"`
	SourceDifferences       json.RawMessage `json:"SourceDifferences"`
	Warnings                []string        `json:"Warnings"`
	Errors                  []string        `json:"Errors"`
	WarningsActualLength    int64           `json:"WarningsActualLength"`
	ErrorsActualLength      int64           `json:"ErrorsActualLength"`
	FailuresActualLength    int64           `json:"FailuresActualLength"`
	SourceDifferencesActual int64           `json:"SourceDifferencesActualLength"`
}

type restoreBudget struct {
	Exceeded bool   `json:"Exceeded"`
	Reason   string `json:"Reason"`
}

func restoreTestStatusFromParsed(parsed, exception string) string {
	if strings.TrimSpace(exception) != "" {
		return RestoreTestFailed
	}
	switch strings.ToLower(strings.TrimSpace(parsed)) {
	case "success":
		return RestoreTestPassed
	case "warning":
		return RestoreTestWarning
	default:
		return RestoreTestFailed
	}
}

func normalizeJSONArray(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || !json.Valid([]byte(trimmed)) {
		return "[]"
	}
	if !strings.HasPrefix(trimmed, "[") {
		return "[" + trimmed + "]"
	}
	return trimmed
}

func (s *Store) recordRestoreTest(ctx context.Context, machineID, backupID, backupName string, rawData json.RawMessage, fallbackStart, fallbackEnd time.Time, fallbackLogs []string, exception string, now time.Time, raiseAlerts bool) (bool, error) {
	raw := strings.TrimSpace(string(rawData))
	if raw == "" || raw == "null" {
		return false, nil
	}
	var data restoreTestReport
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		return false, fmt.Errorf("invalid restore test report: %w", err)
	}
	start, ok := parseReportTime(data.BeginTime)
	if !ok {
		start = fallbackStart
	}
	end, ok := parseReportTime(data.EndTime)
	if !ok {
		end = fallbackEnd
	}
	if start.IsZero() {
		start = end
	}
	if end.IsZero() {
		end = now.UTC()
	}
	if start.IsZero() {
		start = end
	}
	parsed := strings.TrimSpace(data.ParsedResult)
	status := restoreTestStatusFromParsed(parsed, exception)
	warnings := clipLines(data.Warnings, 250, 4000)
	errorsList := clipLines(data.Errors, 250, 4000)
	if exception != "" && len(errorsList) == 0 {
		errorsList = []string{clipRunes(exception, 4000)}
	}
	errMsg := strings.Join(errorsList, "; ")
	if errMsg == "" && status == RestoreTestFailed {
		errMsg = "Restore test failed"
	}
	stoppedEarly := data.Budget != nil && data.Budget.Exceeded
	if stoppedEarly && errMsg == "Restore test failed" && data.Budget.Reason != "" {
		errMsg += " (" + data.Budget.Reason + ")"
	}
	logs := clipLines(fallbackLogs, 1000, 4000)
	if len(logs) == 0 {
		logs = []string{}
	}
	id := "rt_" + sha256Hex(fmt.Sprintf("%s|%s|%s|%s|%s", machineID, backupID, nowText(start), nowText(end), parsed))[:24]
	rt := RestoreTest{
		ID: id, MachineID: machineID, BackupID: backupID, BackupName: defaultString(backupName, backupID),
		StartedAt: start, EndedAt: end, Status: status, Result: parsed, Mode: data.Mode,
		TestedVersion: data.Version, Seed: data.Seed,
		FilesTested: data.FilesTested, FilesPassed: data.FilesPassed, FilesFailed: data.FilesFailed, FilesSkipped: data.FilesSkipped,
		BytesRestored: data.BytesRestored, BytesDownloaded: data.BytesDownloaded, RemoteVolumes: data.RemoteVolumesDownloaded,
		DatabaseRecreated: data.DatabaseRecreated, StoppedEarly: stoppedEarly, ErrorMessage: clipRunes(errMsg, 4000),
		Warnings: warnings, Errors: errorsList,
		FailuresJSON: normalizeJSONArray(data.Failures), SourceDifferenceJSON: normalizeJSONArray(data.SourceDifferences),
		Logs: logs, ReportJSON: raw, CreatedAt: now.UTC(),
	}
	inserted, err := s.InsertRestoreTest(ctx, rt, now)
	if err != nil || !inserted {
		return false, err
	}
	if !raiseAlerts {
		return true, nil
	}
	name := defaultString(rt.BackupName, rt.BackupID)
	switch rt.Status {
	case RestoreTestPassed:
		_ = s.ResolveRestoreTestAlerts(ctx, machineID, backupID, []string{"restore_test_failed", "restore_test_warning"}, "", now)
		_ = s.ResolveRestoreOverdueAlerts(ctx, machineID, backupID, "", now)
		_ = s.ResolveCaseProblem(ctx, machineID, backupID, "restore_test_failed", "A passing restore test", "restore test report", rt.ID, "Restore test passed.", now)
		_ = s.ResolveCaseProblem(ctx, machineID, backupID, "restore_test_overdue", "A passing restore test", "restore test report", rt.ID, "Restore test passed.", now)
		_ = s.AddEvent(ctx, "info", "restore", machineID, fmt.Sprintf("Restore test passed: %s", name), now)
		if target, err := s.ResolveNotifyTarget(ctx, machineID, backupID); err == nil && shouldNotifyLevel(target.Level, "info") {
			_ = s.RecordResolvedAlert(ctx, Alert{
				Fingerprint: "restoretest:" + rt.ID + ":passed", Kind: "restore_test_passed", Severity: "info",
				MachineID: machineID, BackupID: backupID, BackupName: name, RunID: rt.ID,
				Title:  "Restore test passed: " + name,
				Detail: restoreTestDetail(rt, "The sampled files were restored and verified."),
			}, now)
		}
	case RestoreTestWarning:
		fp := "restoretest:" + rt.ID + ":warning"
		_ = s.ResolveRestoreTestAlerts(ctx, machineID, backupID, []string{"restore_test_failed", "restore_test_warning"}, fp, now)
		_ = s.ResolveRestoreOverdueAlerts(ctx, machineID, backupID, "", now)
		_ = s.ResolveCaseProblem(ctx, machineID, backupID, "restore_test_failed", "A passing restore test", "restore test report", rt.ID, "Restore test completed with warnings.", now)
		_ = s.ResolveCaseProblem(ctx, machineID, backupID, "restore_test_overdue", "A passing restore test", "restore test report", rt.ID, "Restore test completed with warnings.", now)
		_ = s.AddEvent(ctx, "warning", "restore", machineID, fmt.Sprintf("Restore test completed with warnings: %s", name), now)
		_, _, _ = s.RaiseAlert(ctx, Alert{
			Fingerprint: fp, Kind: "restore_test_warning", Severity: "warning",
			MachineID: machineID, BackupID: backupID, BackupName: name, RunID: rt.ID,
			Title:  "Restore test completed with warnings: " + name,
			Detail: restoreTestDetail(rt, "Some files were skipped or differed from the source."),
		}, now)
	case RestoreTestFailed:
		fp := "restoretest:" + rt.ID + ":failed"
		_ = s.ResolveRestoreTestAlerts(ctx, machineID, backupID, []string{"restore_test_warning"}, "", now)
		_ = s.AddEvent(ctx, "error", "restore", machineID, fmt.Sprintf("Restore test failed: %s", name), now)
		severity := "error"
		if strings.EqualFold(rt.Result, "Fatal") || rt.Result == "" && strings.Contains(strings.ToLower(rt.ErrorMessage), "fatal") {
			severity = "critical"
		}
		detail := restoreTestDetail(rt, "The sampled files could not all be restored and verified.")
		if rt.ErrorMessage != "" {
			detail += " " + rt.ErrorMessage
		}
		_, _, _ = s.RaiseAlert(ctx, Alert{
			Fingerprint: fp, Kind: "restore_test_failed", Severity: severity,
			MachineID: machineID, BackupID: backupID, BackupName: name, RunID: rt.ID,
			Title:  "Restore test failed: " + name,
			Detail: detail,
		}, now)
	}
	return true, nil
}

func restoreTestDetail(rt RestoreTest, summary string) string {
	parts := []string{summary}
	if rt.FilesTested > 0 {
		parts = append(parts, fmt.Sprintf("Tested %d, passed %d, failed %d, skipped %d.", rt.FilesTested, rt.FilesPassed, rt.FilesFailed, rt.FilesSkipped))
	} else if rt.FilesPassed > 0 || rt.FilesFailed > 0 || rt.FilesSkipped > 0 {
		parts = append(parts, fmt.Sprintf("Passed %d, failed %d, skipped %d.", rt.FilesPassed, rt.FilesFailed, rt.FilesSkipped))
	}
	if rt.StoppedEarly {
		parts = append(parts, "The test stopped early at a configured time or download limit.")
	}
	return strings.Join(parts, " ")
}

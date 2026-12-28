package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// activityReport mirrors the JSON Duplicati's http-report-status module posts.
// Unknown fields are ignored on purpose; Duplicati adds fields over time.
type activityReport struct {
	Operation      string            `json:"operation"`
	Status         string            `json:"status"`
	StartedUTC     string            `json:"startedUtc"`
	ReportedUTC    string            `json:"reportedUtc"`
	ErrorMessage   string            `json:"errorMessage"`
	IsCompleted    bool              `json:"isCompleted"`
	BackendEvents  int64             `json:"backendEvents"`
	LogEntries     int64             `json:"logEntries"`
	Progress       *activityProgress `json:"progress"`
	RecentLogLines []string          `json:"recentLogLines"`
	Metadata       *activityMetadata `json:"metadata"`
}

type activityProgress struct {
	Phase             string  `json:"phase"`
	Progress          float64 `json:"progress"`
	FilesProcessed    int64   `json:"filesProcessed"`
	FileSizeProcessed int64   `json:"fileSizeProcessed"`
	FileCount         int64   `json:"fileCount"`
	FileSize          int64   `json:"fileSize"`
	CountingFiles     bool    `json:"countingFiles"`
	CurrentFilename   string  `json:"currentFilename"`
	CurrentFileOffset int64   `json:"currentFileOffset"`
	ActiveTransfers   int64   `json:"activeTransfers"`
}

type activityMetadata struct {
	DuplicatiVersion string `json:"duplicatiVersion"`
	MachineID        string `json:"machineId"`
	BackupID         string `json:"backupId"`
	BackupName       string `json:"backupName"`
	MachineName      string `json:"machineName"`
	DestinationType  string `json:"destinationType"`
}

// completionReport is the JSON shape produced by Duplicati's JSON result
// serializer. Data contains the operation result; Extra carries metadata such
// as backup-id and backup-name; LogLines is the operation log; Exception is a
// string or null.
type completionReport struct {
	Data      *completionData `json:"Data"`
	Extra     map[string]any  `json:"Extra"`
	LogLines  []string        `json:"LogLines"`
	Exception json.RawMessage `json:"Exception"`
}

type completionData struct {
	MainOperation      string          `json:"MainOperation"`
	ParsedResult       string          `json:"ParsedResult"`
	BeginTime          string          `json:"BeginTime"`
	EndTime            string          `json:"EndTime"`
	Duration           string          `json:"Duration"`
	Version            string          `json:"Version"`
	ExaminedFiles      int64           `json:"ExaminedFiles"`
	ModifiedFiles      int64           `json:"ModifiedFiles"`
	AddedFiles         int64           `json:"AddedFiles"`
	DeletedFiles       int64           `json:"DeletedFiles"`
	SizeOfExamined     int64           `json:"SizeOfExaminedFiles"`
	WarningsActual     int64           `json:"WarningsActualLength"`
	ErrorsActual       int64           `json:"ErrorsActualLength"`
	MessagesActual     int64           `json:"MessagesActualLength"`
	Warnings           []string        `json:"Warnings"`
	Errors             []string        `json:"Errors"`
	BackendStatistics  *backendStats   `json:"BackendStatistics"`
	RestoreTestResults json.RawMessage `json:"RestoreTestResults"`
}

type backendStats struct {
	MainOperation   string `json:"MainOperation"`
	ParsedResult    string `json:"ParsedResult"`
	Version         string `json:"Version"`
	BytesUploaded   int64  `json:"BytesUploaded"`
	KnownFileSize   int64  `json:"KnownFileSize"`
	BackupListCount int64  `json:"BackupListCount"`
}

// availableVersions extracts the restore points Duplicati said existed during
// the run. It is evidence from the log, not a live verification.
func availableVersions(logs []string) []string {
	var consider, remove []string
	for _, line := range logs {
		if i := strings.Index(line, "Backups to consider:"); i >= 0 {
			consider = append(consider, splitVersionList(line[i+len("Backups to consider:"):])...)
		}
		if i := strings.Index(line, "All backups to delete:"); i >= 0 {
			remove = append(remove, splitVersionList(line[i+len("All backups to delete:"):])...)
		}
	}
	if len(consider) == 0 {
		return nil
	}
	drop := map[string]bool{}
	for _, v := range remove {
		drop[v] = true
	}
	out := make([]string, 0, len(consider))
	seen := map[string]bool{}
	for _, v := range consider {
		if drop[v] || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

func splitVersionList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		v := strings.TrimSpace(part)
		if v == "" {
			continue
		}
		if t, ok := parseLooseVersionTime(v); ok {
			v = t.UTC().Format(time.RFC3339)
		}
		out = append(out, v)
	}
	return out
}

func parseLooseVersionTime(s string) (time.Time, bool) {
	s = strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), "\u00a0", " "), "\u202f", " ")
	for _, layout := range []string{
		"2006-01-02 15:04:05", "2006.01.02 15:04:05",
		"02/01/2006 15:04:05", "2/1/2006 15:04:05", "02.01.2006 15:04:05",
		"01/02/2006 15:04:05", "02 Jan 2006 15:04:05", "Jan 2, 2006 3:04:05 PM",
	} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func parseReportTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func activityStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "failed":
		return RunFailed
	case "completed":
		return RunSuccess
	case "started", "progress":
		return RunRunning
	default:
		return ""
	}
}

func fallbackBackupID(backupID, backupName string) string {
	if id := strings.TrimSpace(backupID); id != "" {
		return id
	}
	if name := strings.TrimSpace(backupName); name != "" {
		return name
	}
	return "default"
}

func clipRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}

func clipLines(lines []string, maxLines, maxRunes int) []string {
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = clipRunes(strings.ToValidUTF8(l, "?"), maxRunes)
	}
	return out
}

// IngestActivity applies one activity snapshot and returns the run plus
// whether anything changed. Reports may arrive twice or out of order; once a
// completion report has finalized a run, late progress snapshots do not
// reopen or downgrade it.
func (s *Store) IngestActivity(ctx context.Context, machineID string, body []byte, now time.Time) (Run, bool, error) {
	// Correlation is find-then-insert. Serializing ingestion inside this single
	// instance makes concurrent duplicate deliveries update one run.
	s.ingestMu.Lock()
	defer s.ingestMu.Unlock()
	var rep activityReport
	if err := json.Unmarshal(body, &rep); err != nil {
		return Run{}, false, fmt.Errorf("invalid activity report: %w", err)
	}
	newStatus := activityStatus(rep.Status)
	if newStatus == "" {
		return Run{}, false, errors.New("activity report has an unknown status")
	}
	op := strings.TrimSpace(rep.Operation)
	if op == "" {
		op = "Backup"
	}
	if strings.EqualFold(op, "RestoreTest") {
		// Restore tests are stored in restore_tests from their completion report;
		// their progress snapshots must not create backup runs.
		return Run{}, false, nil
	}
	meta := rep.Metadata
	if meta == nil {
		meta = &activityMetadata{}
	}
	started, ok := parseReportTime(rep.StartedUTC)
	reported, rok := parseReportTime(rep.ReportedUTC)
	if !rok {
		reported = now.UTC()
	}
	if !ok {
		started = reported
	}
	backupID := fallbackBackupID(meta.BackupID, meta.BackupName)
	backupName := meta.BackupName
	if backupName == "" {
		backupName = backupID
	}

	run, err := s.FindRunNear(ctx, machineID, backupID, op, started, 10*time.Second)
	existing := err == nil
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Run{}, false, err
	}

	// Late progress snapshots must not reopen a run that reached a final state.
	if existing && run.Terminal() && newStatus == RunRunning {
		return run, false, nil
	}

	wasTerminal := existing && run.Terminal()
	oldStatus, oldResult := run.Status, run.Result
	if !existing {
		run = Run{
			ID:             newRandomID(16),
			MachineID:      machineID,
			BackupID:       backupID,
			BackupName:     backupName,
			Operation:      op,
			StartedAt:      started,
			Status:         RunRunning,
			CreatedAt:      now.UTC(),
			RecentLogs:     []string{},
			CompletionLogs: []string{},
		}
	}
	if run.BackupName == "" || (run.BackupName == run.BackupID && backupName != "") {
		run.BackupName = backupName
	}
	run.BackendEvents = rep.BackendEvents
	run.LogEntries = rep.LogEntries
	if rep.Progress != nil {
		p := rep.Progress
		run.Phase = p.Phase
		run.Progress = p.Progress
		run.FilesProcessed = p.FilesProcessed
		run.BytesProcessed = p.FileSizeProcessed
		run.FilesTotal = p.FileCount
		run.BytesTotal = p.FileSize
		run.CountingFiles = p.CountingFiles
		run.CurrentFile = p.CurrentFilename
		run.CurrentFileOffset = p.CurrentFileOffset
		run.ActiveTransfers = p.ActiveTransfers
	}
	run.RecentLogs = clipLines(rep.RecentLogLines, 250, 4000)
	run.UpdatedAt = now.UTC()

	if !existing || newStatus != RunRunning {
		if run.Result == "" {
			// A completion report has not finalized this run, so the activity
			// status is authoritative.
			run.Status = newStatus
			switch newStatus {
			case RunSuccess:
				run.Progress = 1
				run.Phase = "Complete"
				if run.EndedAt == nil {
					end := reported
					run.EndedAt = &end
				}
				// Completed with an error message means files failed but the
				// operation itself returned: surface as a warning. Preserve an
				// existing warning when this snapshot is replayed, even if a
				// replay omits the message.
				if rep.ErrorMessage != "" || run.ErrorMessage != "" {
					run.Status = RunWarning
					if run.ErrorMessage == "" {
						run.ErrorMessage = clipRunes(rep.ErrorMessage, 4000)
					}
				}
			case RunWarning:
				run.Progress = 1
				run.Phase = "Complete"
				run.ErrorMessage = clipRunes(rep.ErrorMessage, 4000)
				if run.EndedAt == nil {
					end := reported
					run.EndedAt = &end
				}
			case RunFailed:
				run.Phase = "Complete"
				run.ErrorMessage = clipRunes(rep.ErrorMessage, 4000)
				if run.EndedAt == nil {
					end := reported
					run.EndedAt = &end
				}
			}
		} else if newStatus == RunFailed && run.Status != RunFailed {
			// The activity module saw the exception even if the completion
			// report only carried a non-fatal parsed result.
			run.Status = RunFailed
			run.ErrorMessage = clipRunes(rep.ErrorMessage, 4000)
			if run.EndedAt == nil {
				end := reported
				run.EndedAt = &end
			}
		}
	}

	changed := !existing || oldStatus != run.Status || oldResult != run.Result || newStatus == RunRunning
	if !existing {
		if err := s.InsertRun(ctx, &run); err != nil {
			return Run{}, false, err
		}
		_ = s.AddEvent(ctx, "info", "job", machineID, fmt.Sprintf("%s started: %s", op, run.BackupName), now)
	} else {
		if err := s.UpdateRun(ctx, &run); err != nil {
			return Run{}, false, err
		}
	}
	if run.Terminal() && (!wasTerminal || oldStatus != run.Status) {
		_ = s.AddEvent(ctx, jobEventLevel(run.Status), "job", machineID, jobEventMessage(run), now)
		_ = s.syncRunAlert(ctx, run, now)
	}
	return run, changed, nil
}

func jobEventLevel(status string) string {
	switch status {
	case RunFailed, RunInterrupted:
		return "error"
	case RunWarning:
		return "warning"
	default:
		return "info"
	}
}

func jobEventMessage(r Run) string {
	switch r.Status {
	case RunSuccess:
		return fmt.Sprintf("%s completed: %s", r.Operation, r.BackupName)
	case RunWarning:
		return fmt.Sprintf("%s completed with warnings: %s", r.Operation, r.BackupName)
	case RunFailed:
		return fmt.Sprintf("%s failed: %s", r.Operation, r.BackupName)
	case RunInterrupted:
		return fmt.Sprintf("%s was interrupted: %s", r.Operation, r.BackupName)
	default:
		return fmt.Sprintf("%s finished: %s", r.Operation, r.BackupName)
	}
}

func extraString(m map[string]any, keys ...string) string {
	for _, want := range keys {
		for k, v := range m {
			if strings.EqualFold(k, want) {
				switch x := v.(type) {
				case string:
					return strings.TrimSpace(x)
				case float64:
					return fmt.Sprintf("%v", x)
				}
			}
		}
	}
	return ""
}

func rawJSONString(raw json.RawMessage) string {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(string(raw))
}

func completionOutcome(parsed, exception string) (status, errMsg string) {
	parsed = strings.TrimSpace(parsed)
	if exception != "" {
		return RunFailed, clipRunes(exception, 4000)
	}
	switch strings.ToLower(parsed) {
	case "success":
		return RunSuccess, ""
	case "warning":
		return RunWarning, ""
	case "error", "fatal":
		if parsed == "" {
			parsed = "Error"
		}
		return RunFailed, "Operation reported " + parsed
	default:
		// Unknown result names are treated as a warning: the operation sent a
		// report, but did not claim clean success.
		if parsed == "" {
			return RunWarning, "Completion report had no parsed result"
		}
		return RunWarning, "Operation reported " + parsed
	}
}

// IngestCompletion applies a completion report. It correlates with the run
// created by activity snapshots by machine, backup, operation and start time,
// or creates the run if activity reporting was unavailable.
func (s *Store) IngestCompletion(ctx context.Context, machineID string, body []byte, now time.Time) (Run, bool, error) {
	return s.ingestCompletion(ctx, machineID, body, now, true)
}

// IngestHistoricalCompletion imports a run fetched from Duplicati's log API
// without raising fresh alerts for an old failure.
func (s *Store) IngestHistoricalCompletion(ctx context.Context, machineID string, body []byte, now time.Time) (Run, bool, error) {
	return s.ingestCompletion(ctx, machineID, body, now, false)
}

func (s *Store) ingestCompletion(ctx context.Context, machineID string, body []byte, now time.Time, raiseAlerts bool) (Run, bool, error) {
	s.ingestMu.Lock()
	defer s.ingestMu.Unlock()
	var envelope struct {
		Data      json.RawMessage `json:"Data"`
		Extra     map[string]any  `json:"Extra"`
		LogLines  []string        `json:"LogLines"`
		Exception json.RawMessage `json:"Exception"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return Run{}, false, fmt.Errorf("invalid completion report: %w", err)
	}
	if len(envelope.Data) == 0 || strings.TrimSpace(string(envelope.Data)) == "null" {
		return Run{}, false, errors.New("completion report has no Data")
	}
	// Restore test results reuse Version for the backup version (a number),
	// while backup results put the Duplicati version there (a string). Detect
	// the operation from the raw envelope before decoding into completionData.
	var probe struct {
		MainOperation string `json:"MainOperation"`
	}
	_ = json.Unmarshal(envelope.Data, &probe)
	probeOp := extraString(envelope.Extra, "OperationName", "operationName", "Operation")
	if probeOp == "" {
		probeOp = strings.TrimSpace(probe.MainOperation)
	}
	if extra := envelope.Extra; extra != nil {
		backupID := extraString(extra, "backup-id", "BackupId")
		backupName := extraString(extra, "backup-name", "BackupName")
		backupID = fallbackBackupID(backupID, backupName)
		if backupName == "" {
			backupName = backupID
		}
		if strings.EqualFold(strings.TrimSpace(probeOp), "RestoreTest") {
			changed, err := s.recordRestoreTest(ctx, machineID, backupID, backupName, envelope.Data, time.Time{}, time.Time{},
				clipLines(envelope.LogLines, 1000, 4000), rawJSONString(envelope.Exception), now, raiseAlerts)
			return Run{}, changed, err
		}
	} else if strings.EqualFold(strings.TrimSpace(probeOp), "RestoreTest") {
		changed, err := s.recordRestoreTest(ctx, machineID, "default", "default", envelope.Data, time.Time{}, time.Time{},
			clipLines(envelope.LogLines, 1000, 4000), rawJSONString(envelope.Exception), now, raiseAlerts)
		return Run{}, changed, err
	}
	var rep completionReport
	if err := json.Unmarshal(body, &rep); err != nil {
		return Run{}, false, fmt.Errorf("invalid completion report: %w", err)
	}
	if rep.Data == nil {
		return Run{}, false, errors.New("completion report has no Data")
	}
	extra := rep.Extra
	if extra == nil {
		extra = map[string]any{}
	}
	op := extraString(extra, "OperationName", "operationName", "Operation")
	if op == "" {
		op = strings.TrimSpace(rep.Data.MainOperation)
	}
	if op == "" && rep.Data.BackendStatistics != nil {
		op = strings.TrimSpace(rep.Data.BackendStatistics.MainOperation)
	}
	if op == "" {
		op = "Backup"
	}
	backupID := extraString(extra, "backup-id", "BackupId")
	backupName := extraString(extra, "backup-name", "BackupName")
	backupID = fallbackBackupID(backupID, backupName)
	if backupName == "" {
		backupName = backupID
	}
	end, ok := parseReportTime(rep.Data.EndTime)
	if !ok {
		end = now.UTC()
	}
	start, ok := parseReportTime(rep.Data.BeginTime)
	if !ok {
		start = end
	}
	parsed := strings.TrimSpace(rep.Data.ParsedResult)
	if parsed == "" && rep.Data.BackendStatistics != nil {
		parsed = strings.TrimSpace(rep.Data.BackendStatistics.ParsedResult)
	}
	if parsed == "" {
		parsed = extraString(extra, "ParsedResult")
	}
	exception := rawJSONString(rep.Exception)
	status, errMsg := completionOutcome(parsed, exception)

	completionLogs := clipLines(rep.LogLines, 1000, 4000)
	warnings := clipLines(rep.Data.Warnings, 250, 4000)
	errorsList := clipLines(rep.Data.Errors, 250, 4000)
	if exception != "" && len(errorsList) == 0 {
		errorsList = []string{clipRunes(exception, 4000)}
	}
	warningCount, errorCount := rep.Data.WarningsActual, rep.Data.ErrorsActual
	if warningCount == 0 && len(warnings) > 0 {
		warningCount = int64(len(warnings))
	}
	if errorCount == 0 && len(errorsList) > 0 {
		errorCount = int64(len(errorsList))
	}
	if status == RunSuccess && (warningCount > 0 || errorCount > 0) {
		status = RunWarning
	}

	run, err := s.FindRunNear(ctx, machineID, backupID, op, start, 10*time.Second)
	existing := err == nil
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Run{}, false, err
	}
	wasTerminal := existing && run.Terminal()
	oldStatus, oldResult := run.Status, run.Result
	if !existing {
		run = Run{
			ID:             newRandomID(16),
			MachineID:      machineID,
			BackupID:       backupID,
			BackupName:     backupName,
			Operation:      op,
			StartedAt:      start,
			CreatedAt:      now.UTC(),
			RecentLogs:     []string{},
			CompletionLogs: []string{},
		}
	}
	if run.BackupName == "" {
		run.BackupName = backupName
	}
	run.Result = parsed
	run.Status = status
	if !(status == RunWarning && errMsg == "" && run.ErrorMessage != "") {
		run.ErrorMessage = errMsg
	}
	run.Progress = 1
	run.Phase = "Complete"
	run.EndedAt = &end
	run.CompletionLogs = completionLogs
	run.AvailableVersions = availableVersions(completionLogs)
	run.Warnings = warnings
	run.Errors = errorsList
	run.WarningsCount, run.ErrorsCount = warningCount, errorCount
	run.ModifiedFiles = rep.Data.ModifiedFiles + rep.Data.AddedFiles + rep.Data.DeletedFiles
	run.FilesTotal = rep.Data.ExaminedFiles
	run.BytesTotal = rep.Data.SizeOfExamined
	// A completed report describes the whole operation; clear stale live
	// progress zeros from an activity snapshot that only carried the start.
	if rep.Data.ExaminedFiles > 0 {
		run.FilesProcessed = rep.Data.ExaminedFiles
	}
	if rep.Data.SizeOfExamined > 0 {
		run.BytesProcessed = rep.Data.SizeOfExamined
	}
	if bs := rep.Data.BackendStatistics; bs != nil {
		run.StorageBytes = bs.KnownFileSize
		run.UploadedBytes = bs.BytesUploaded
		run.AvailableCount = bs.BackupListCount
		if run.DuplicatiVersion == "" {
			run.DuplicatiVersion = strings.TrimSpace(bs.Version)
		}
	}
	if v := strings.TrimSpace(rep.Data.Version); v != "" {
		run.DuplicatiVersion = v
	}
	if rep.Data.ErrorsActual == 0 && errorCount > 0 {
		run.ErrorsCount = errorCount
	}
	// Keep the run duration consistent with the completion report's clock.
	if run.StartedAt.IsZero() {
		run.StartedAt = start
	}
	run.UpdatedAt = now.UTC()
	if !existing {
		if err := s.InsertRun(ctx, &run); err != nil {
			return Run{}, false, err
		}
		if raiseAlerts {
			_ = s.AddEvent(ctx, "info", "job", machineID, fmt.Sprintf("%s started: %s", op, run.BackupName), now)
		}
	} else if err := s.UpdateRun(ctx, &run); err != nil {
		return Run{}, false, err
	}
	changed := !existing || oldStatus != run.Status || oldResult != run.Result || !wasTerminal
	// A completion report that merely adds the parsed result (Success, Warning)
	// to a run already finalized by the activity module is not a second finish.
	if run.Terminal() && raiseAlerts {
		if !wasTerminal || oldStatus != run.Status {
			_ = s.AddEvent(ctx, jobEventLevel(run.Status), "job", machineID, jobEventMessage(run), now)
		}
		// A completion report can refine a failed run to Fatal after the
		// activity snapshot already opened an alert, so refresh on result changes
		// too even when the finish event is not emitted again.
		if !wasTerminal || oldStatus != run.Status || oldResult != run.Result {
			_ = s.syncRunAlert(ctx, run, now)
		}
	}
	// A restore test that ran after this backup is embedded in the backup
	// report as well as reported on its own; the deterministic id deduplicates
	// the two deliveries.
	if raw := rep.Data.RestoreTestResults; len(raw) > 0 && string(raw) != "null" {
		if _, rerr := s.recordRestoreTest(ctx, machineID, backupID, backupName, raw, start, end, completionLogs, "", now, raiseAlerts); rerr != nil {
			return run, changed, rerr
		}
	}
	return run, changed, nil
}

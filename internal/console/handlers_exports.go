package console

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vals := range v {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func filterQuery(values map[string]string) string {
	if len(values) == 0 {
		return ""
	}
	q := url.Values{}
	for k, v := range values {
		if strings.TrimSpace(v) != "" {
			q.Set(k, v)
		}
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

func safeCSVCell(value string) string {
	if value == "" {
		return value
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}

func writeExport(w http.ResponseWriter, format, filename string, headers []string, rows [][]string, items []map[string]any) {
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		cw := csv.NewWriter(w)
		_ = cw.Write(headers)
		for _, row := range rows {
			safe := make([]string, len(row))
			for i, cell := range row {
				safe[i] = safeCSVCell(cell)
			}
			_ = cw.Write(safe)
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"generatedAt": time.Now().UTC().Format(time.RFC3339),
		"count":       len(items),
		"items":       items,
	})
}

func (s *Server) exportJobsData(r *http.Request) ([]map[string]any, error) {
	machines, runs, err := s.queryJobRuns(r, 1000)
	if err != nil {
		return nil, err
	}
	names := machineNameMap(machines)
	items := make([]map[string]any, 0, len(runs))
	for _, run := range runs {
		var ended any
		if run.EndedAt != nil {
			ended = run.EndedAt.UTC().Format(time.RFC3339)
		}
		machineName := names[run.MachineID]
		if machineName == "" {
			machineName = run.MachineName
		}
		items = append(items, map[string]any{
			"id": run.ID, "machineId": run.MachineID, "machineName": machineName,
			"backupId": run.BackupID, "backupName": run.BackupName, "operation": run.Operation,
			"status": run.Status, "result": run.Result,
			"startedAt": run.StartedAt.UTC().Format(time.RFC3339), "endedAt": ended,
			"durationSeconds": int64(run.Duration().Seconds()),
			"files":           run.FilesTotal, "sourceBytes": run.BytesTotal, "storageBytes": run.StorageBytes,
			"uploadedBytes": run.UploadedBytes, "modifiedFiles": run.ModifiedFiles,
			"warningsCount": run.WarningsCount, "errorsCount": run.ErrorsCount,
			"availableVersions": run.AvailableCount, "duplicatiVersion": run.DuplicatiVersion,
			"errorMessage": run.ErrorMessage,
		})
	}
	return items, nil
}

func (s *Server) handleExportJobs(w http.ResponseWriter, r *http.Request) {
	format := "csv"
	if strings.HasSuffix(r.URL.Path, ".json") {
		format = "json"
	}
	items, err := s.exportJobsData(r)
	if err != nil {
		s.apiLoadError(w, "export jobs", err)
		return
	}
	headers := []string{"id", "machineId", "machineName", "backupId", "backupName", "operation", "status", "result", "startedAt", "endedAt", "durationSeconds", "files", "sourceBytes", "storageBytes", "uploadedBytes", "modifiedFiles", "warningsCount", "errorsCount", "availableVersions", "duplicatiVersion", "errorMessage"}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		row := make([]string, len(headers))
		for i, h := range headers {
			row[i] = fmt.Sprint(item[h])
			if item[h] == nil {
				row[i] = ""
			}
		}
		rows = append(rows, row)
	}
	writeExport(w, format, "dupliconsole-jobs."+format, headers, rows, items)
}

func (s *Server) handleExportRun(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	format := "json"
	id := file
	switch {
	case strings.HasSuffix(file, ".json"):
		id = strings.TrimSuffix(file, ".json")
	case strings.HasSuffix(file, ".csv"):
		format = "csv"
		id = strings.TrimSuffix(file, ".csv")
	default:
		http.NotFound(w, r)
		return
	}
	run, err := s.store.GetRun(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !viewerFromCtx(r).AllowsBackupID(run.MachineID, run.BackupID) {
		http.NotFound(w, r)
		return
	}
	var ended any
	if run.EndedAt != nil {
		ended = run.EndedAt.UTC().Format(time.RFC3339)
	}
	item := map[string]any{
		"id": run.ID, "machineId": run.MachineID, "machineName": run.MachineName,
		"backupId": run.BackupID, "backupName": run.BackupName, "operation": run.Operation,
		"status": run.Status, "result": run.Result, "errorMessage": run.ErrorMessage,
		"startedAt": run.StartedAt.UTC().Format(time.RFC3339), "endedAt": ended,
		"durationSeconds": int64(run.Duration().Seconds()),
		"files":           run.FilesTotal, "sourceBytes": run.BytesTotal, "storageBytes": run.StorageBytes,
		"uploadedBytes": run.UploadedBytes, "modifiedFiles": run.ModifiedFiles,
		"warningsCount": run.WarningsCount, "errorsCount": run.ErrorsCount,
		"availableVersions": run.AvailableVersions, "availableCount": run.AvailableCount,
		"duplicatiVersion": run.DuplicatiVersion, "warnings": run.Warnings, "errors": run.Errors,
		"logs": run.Logs(), "recentLogs": run.RecentLogs, "completionLogs": run.CompletionLogs,
	}
	if format == "json" {
		writeExport(w, "json", "dupliconsole-run-"+run.ID+".json", nil, nil, []map[string]any{item})
		return
	}
	headers := []string{"id", "machineId", "status", "result", "startedAt", "endedAt", "backupId", "backupName", "operation", "errorMessage", "logs"}
	row := []string{run.ID, run.MachineID, run.Status, run.Result, run.StartedAt.UTC().Format(time.RFC3339), fmt.Sprint(ended), run.BackupID, run.BackupName, run.Operation, run.ErrorMessage, strings.Join(run.Logs(), "\n")}
	if ended == nil {
		row[5] = ""
	}
	writeExport(w, "csv", "dupliconsole-run-"+run.ID+".csv", headers, [][]string{row}, nil)
}

func (s *Server) exportEventsData(r *http.Request) ([]map[string]any, error) {
	ctx := r.Context()
	viewer := viewerFromCtx(r)
	q := r.URL.Query()
	level := q.Get("level")
	if !validEventLevel(level) {
		level = ""
	}
	category := q.Get("category")
	if !eventCategories[category] {
		category = ""
	}
	machineFilter := q.Get("machine")
	search := cleanField(q.Get("q"), 200)
	allMachines, err := s.store.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	machines := filterMachinesForViewer(allMachines, viewer)
	allowed := machineIDSet(machines)
	if viewer.Restricted() && (len(machines) == 0 || (machineFilter != "" && !allowed[machineFilter])) {
		return []map[string]any{}, nil
	}
	filter := EventFilter{Level: level, Category: category, MachineID: machineFilter, Query: search, Limit: 1000}
	if viewer.Restricted() {
		filter.MachineIDs = machineIDsFromSet(allowed)
	}
	events, err := s.store.ListEvents(ctx, filter)
	if err != nil {
		return nil, err
	}
	events = filterEventsForViewer(events, viewer)
	names := machineNameMap(machines)
	items := make([]map[string]any, 0, len(events))
	for _, e := range events {
		items = append(items, map[string]any{
			"id": e.ID, "time": e.Time.UTC().Format(time.RFC3339), "level": e.Level,
			"category": e.Category, "machineId": e.MachineID, "machineName": names[e.MachineID],
			"message": e.Message,
		})
	}
	return items, nil
}

func (s *Server) handleExportEvents(w http.ResponseWriter, r *http.Request) {
	format := "csv"
	if strings.HasSuffix(r.URL.Path, ".json") {
		format = "json"
	}
	items, err := s.exportEventsData(r)
	if err != nil {
		s.apiLoadError(w, "export events", err)
		return
	}
	headers := []string{"id", "time", "level", "category", "machineId", "machineName", "message"}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		row := make([]string, len(headers))
		for i, h := range headers {
			if item[h] != nil {
				row[i] = fmt.Sprint(item[h])
			}
		}
		rows = append(rows, row)
	}
	writeExport(w, format, "dupliconsole-events."+format, headers, rows, items)
}

func (s *Server) handleExportMachines(w http.ResponseWriter, r *http.Request) {
	format := "csv"
	if strings.HasSuffix(r.URL.Path, ".json") {
		format = "json"
	}
	ctx := r.Context()
	viewer := viewerFromCtx(r)
	all, err := s.store.ListMachines(ctx)
	if err != nil {
		s.apiLoadError(w, "export machines", err)
		return
	}
	machines := filterMachinesForViewer(all, viewer)
	sort.SliceStable(machines, func(i, j int) bool {
		return strings.ToLower(machines[i].DisplayName()) < strings.ToLower(machines[j].DisplayName())
	})
	connected := s.hub.ConnectedIDs()
	items := make([]map[string]any, 0, len(machines))
	for _, m := range machines {
		var seen, connectedAt, disconnected any
		if m.LastSeenAt != nil {
			seen = m.LastSeenAt.UTC().Format(time.RFC3339)
		}
		if m.LastConnectedAt != nil {
			connectedAt = m.LastConnectedAt.UTC().Format(time.RFC3339)
		}
		if m.LastDisconnectedAt != nil {
			disconnected = m.LastDisconnectedAt.UTC().Format(time.RFC3339)
		}
		items = append(items, map[string]any{
			"id": m.ID, "reportedMachineId": m.ReportedMachineID, "machineName": m.MachineName,
			"displayName": m.DisplayName(), "alias": m.Alias, "group": m.GroupName, "organizationId": machineOrganizationID(m), "tags": strings.Join(m.Tags, " "),
			"os": m.OS, "version": m.Version, "packageType": m.PackageType, "status": m.Status,
			"connected": connected[m.ID], "createdAt": m.CreatedAt.UTC().Format(time.RFC3339),
			"lastConnectedAt": connectedAt, "lastSeenAt": seen, "lastDisconnectedAt": disconnected,
			"reportingState": m.ReportingState, "settingsError": m.SettingsError,
		})
	}
	headers := []string{"id", "reportedMachineId", "machineName", "displayName", "alias", "group", "organizationId", "tags", "os", "version", "packageType", "status", "connected", "createdAt", "lastConnectedAt", "lastSeenAt", "lastDisconnectedAt", "reportingState", "settingsError"}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		row := make([]string, len(headers))
		for i, h := range headers {
			if item[h] != nil {
				row[i] = fmt.Sprint(item[h])
			}
		}
		rows = append(rows, row)
	}
	writeExport(w, format, "dupliconsole-machines."+format, headers, rows, items)
}

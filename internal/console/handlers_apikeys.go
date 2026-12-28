package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func requestAPIKey(r *http.Request) string {
	if key := strings.TrimSpace(r.URL.Query().Get("api_key")); key != "" {
		return key
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func (s *Server) apiKeyAllowed(k APIKey, now time.Time) bool {
	if k.RateLimitPerMinute <= 0 {
		return true
	}
	s.apiKeyMu.Lock()
	if s.apiKeyLimiters == nil {
		s.apiKeyLimiters = map[int64]*windowLimiter{}
	}
	lim, ok := s.apiKeyLimiters[k.ID]
	if !ok {
		lim = newWindowLimiter(k.RateLimitPerMinute, time.Minute)
		s.apiKeyLimiters[k.ID] = lim
	}
	s.apiKeyMu.Unlock()
	return lim.allow("key", now)
}

func (s *Server) authenticateAPIKey(w http.ResponseWriter, r *http.Request, scope string) (*http.Request, bool) {
	raw := requestAPIKey(r)
	if raw == "" {
		writeJSONError(w, http.StatusUnauthorized, "API key required")
		return r, false
	}
	now := time.Now().UTC()
	k, err := s.store.AuthenticateAPIKey(r.Context(), raw, scope, now)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "invalid API key")
		return r, false
	}
	if !s.apiKeyAllowed(k, now) {
		w.Header().Set("Retry-After", "60")
		writeJSONError(w, http.StatusTooManyRequests, "API key rate limit exceeded")
		return r, false
	}
	viewer := apiKeyViewer(k)
	if !viewer.All {
		if machines, err := s.store.ListMachines(r.Context()); err == nil {
			viewer.FullMachineIDs = map[string]bool{}
			for _, m := range machines {
				if viewer.MachineIDs[m.ID] || (m.GroupName != "" && viewer.Groups[m.GroupName]) {
					viewer.FullMachineIDs[m.ID] = true
				}
			}
		}
	}
	ctx := context.WithValue(r.Context(), viewerCtxKey, viewer)
	return r.WithContext(ctx), true
}

// requireReadAPI accepts either a dashboard session or a read-scope API key.
// An explicitly supplied invalid key returns 401 instead of falling back to a
// browser redirect, so widgets and scripts get a useful answer.
func (s *Server) requireReadAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if requestAPIKey(r) != "" {
			r2, ok := s.authenticateAPIKey(w, r, "read")
			if !ok {
				return
			}
			next(w, r2)
			return
		}
		s.requireAuth(next)(w, r)
	}
}

func (s *Server) requireUploadAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r2, ok := s.authenticateAPIKey(w, r, "upload")
		if !ok {
			return
		}
		next(w, r2)
	}
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	label := cleanField(r.PostForm.Get("label"), 80)
	if label == "" {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"api_key_label"}})
		return
	}
	scope := strings.TrimSpace(r.PostForm.Get("scope"))
	if scope == "" {
		scope = "read"
	}
	if scope != "read" && scope != "upload" && scope != "read_upload" {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"api_key_scope"}})
		return
	}
	rate, err := strconv.Atoi(defaultString(strings.TrimSpace(r.PostForm.Get("rate_limit_per_minute")), "0"))
	if err != nil || rate < 0 || rate > 100000 {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"api_key_rate"}})
		return
	}
	var machines, groups []string
	seenM, seenG := map[string]bool{}, map[string]bool{}
	for _, id := range r.PostForm["key_machines"] {
		id = strings.TrimSpace(id)
		if id != "" && !seenM[id] {
			seenM[id] = true
			machines = append(machines, id)
		}
	}
	for _, g := range r.PostForm["key_groups"] {
		g = cleanField(g, 80)
		if g != "" && !seenG[g] {
			seenG[g] = true
			groups = append(groups, g)
		}
	}
	now := time.Now().UTC()
	raw := "dcr_" + newSessionToken()
	prefix := raw[:12]
	if _, err := s.store.CreateAPIKey(ctx, APIKey{
		Label: label, Prefix: prefix, Scope: scope, Machines: machines, Groups: groups, RateLimitPerMinute: rate,
	}, sha256Hex(raw), now); err != nil {
		http.Error(w, "could not create API key", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", fmt.Sprintf("API key created: %s (%s)", label, scope), now)
	reveal := s.putReveal(raw, label, now)
	s.redirect(w, r, "/settings", map[string][]string{"reveal_key": {reveal}, "ok": {"api_key_created"}})
}

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request, _ Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.store.RevokeAPIKey(r.Context(), id, time.Now().UTC()); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		http.Error(w, "could not revoke API key", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(r.Context(), "info", "security", "", "API key revoked", time.Now().UTC())
	s.redirect(w, r, "/settings", map[string][]string{"ok": {"api_key_revoked"}})
}

func (s *Server) handleAPIUpload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	body, err := readBounded(w, r, 4<<20)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "upload body is missing or too large")
		return
	}
	reports, err := splitUploadReports(body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	viewer := viewerFromCtx(r)
	queryMachine := strings.TrimSpace(r.URL.Query().Get("machine"))
	if queryMachine == "" {
		queryMachine = strings.TrimSpace(r.URL.Query().Get("server"))
	}
	queryBackupID := strings.TrimSpace(r.URL.Query().Get("backup_id"))
	queryBackupName := strings.TrimSpace(r.URL.Query().Get("backup_name"))
	imported, skipped := 0, 0
	var failures []string
	for i, raw := range reports {
		var top map[string]any
		if err := json.Unmarshal(raw, &top); err != nil {
			failures = append(failures, fmt.Sprintf("report %d: invalid JSON", i+1))
			continue
		}
		extra, _ := top["Extra"].(map[string]any)
		machineRef := queryMachine
		if machineRef == "" && extra != nil {
			machineRef = extraString(extra, "machine-id", "machineName", "MachineId", "MachineName", "machine-name")
			if machineRef == "" {
				machineRef = extraString(extra, "machine-name", "MachineName")
			}
		}
		m, ok, err := s.findUploadMachine(ctx, machineRef)
		if err != nil {
			s.apiLoadError(w, "upload machine", err)
			return
		}
		if !ok {
			writeJSONError(w, http.StatusBadRequest, "machine not found; pass ?machine=<machine id, name or reported id>")
			return
		}
		if !viewer.Allows(m) {
			writeJSONError(w, http.StatusForbidden, "this API key cannot upload for that machine")
			return
		}
		reportBody := raw
		if _, hasData := top["Data"]; !hasData {
			extra := map[string]any{
				"OperationName": defaultString(extraString(top, "MainOperation", "OperationName"), "Backup"),
				"machine-id":    m.ReportedMachineID, "machine-name": m.MachineName,
				"backup-id":   defaultString(defaultString(extraString(top, "backup-id", "BackupId"), queryBackupID), "default"),
				"backup-name": defaultString(defaultString(extraString(top, "backup-name", "BackupName"), queryBackupName), "default"),
			}
			wrapped := map[string]any{
				"Data":      top,
				"Extra":     extra,
				"LogLines":  stringSliceFromAny(top["Messages"]),
				"Exception": nil,
			}
			reportBody, _ = json.Marshal(wrapped)
		}
		_, changed, err := s.store.IngestCompletion(ctx, m.ID, reportBody, now)
		if err != nil {
			failures = append(failures, fmt.Sprintf("report %d: %v", i+1, err))
			continue
		}
		if changed {
			imported++
		} else {
			skipped++
		}
	}
	if imported > 0 {
		_ = s.store.AddEvent(ctx, "info", "ingest", "", fmt.Sprintf("API upload imported %d report(s), skipped %d", imported, skipped), now)
		s.broker.Publish()
	}
	resp := map[string]any{"imported": imported, "skipped": skipped, "failed": len(failures)}
	if len(failures) > 0 {
		resp["errors"] = failures
	}
	writeJSON(w, http.StatusOK, resp)
}

func splitUploadReports(body []byte) ([]json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, errors.New("empty upload body")
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []json.RawMessage
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, errors.New("invalid JSON report array")
		}
		return list, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, errors.New("invalid JSON report")
	}
	if raw, ok := obj["reports"]; ok && !strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, errors.New("invalid reports list")
		}
		return list, nil
	}
	return []json.RawMessage{json.RawMessage(trimmed)}, nil
}

func (s *Server) findUploadMachine(ctx context.Context, ref string) (Machine, bool, error) {
	if ref == "" {
		return Machine{}, false, nil
	}
	if m, err := s.store.GetMachine(ctx, ref); err == nil {
		return m, true, nil
	}
	if m, err := s.store.FindMachineByReportedID(ctx, ref); err == nil {
		return m, true, nil
	}
	if m, err := s.store.FindMachineByName(ctx, ref); err == nil {
		return m, true, nil
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		return Machine{}, false, err
	}
	for _, m := range machines {
		if strings.EqualFold(m.Alias, ref) {
			return m, true, nil
		}
	}
	return Machine{}, false, nil
}

func (s *Server) handleAPISummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	viewer := viewerFromCtx(r)
	machines, _, ids, err := s.visibleMachines(ctx, viewer)
	if err != nil {
		s.apiLoadError(w, "summary machines", err)
		return
	}
	var totalServers int64
	for _, m := range machines {
		if m.Status == StatusActive {
			totalServers++
		}
	}
	var jobs int
	var source, storage, uploaded int64
	var last time.Time
	if viewer.Unrestricted() {
		jobs, source, storage, uploaded, last, err = s.store.LatestJobTotals(ctx)
		if err != nil {
			s.apiLoadError(w, "summary totals", err)
			return
		}
	} else if len(ids) > 0 && !viewerNeedsBackupFilter(ids, viewer) {
		jobs, source, storage, uploaded, last, err = s.store.LatestJobTotalsForMachines(ctx, ids)
		if err != nil {
			s.apiLoadError(w, "summary totals", err)
			return
		}
	} else if len(ids) > 0 {
		runs, err := s.store.ListAllRuns(ctx, RunFilter{MachineIDs: ids})
		if err != nil {
			s.apiLoadError(w, "summary runs", err)
			return
		}
		runs = filterRunsForViewer(runs, viewer)
		seen := map[string]bool{}
		for _, r := range runs {
			key := r.MachineID + "\x00" + r.BackupID
			if !seen[key] {
				seen[key] = true
				jobs++
				source += r.BytesTotal
				storage += r.StorageBytes
			}
			uploaded += r.UploadedBytes
			if r.StartedAt.After(last) {
				last = r.StartedAt
			}
		}
	}
	var seconds float64
	if !last.IsZero() {
		seconds = time.Since(last).Seconds()
		if seconds < 0 {
			seconds = 0
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"totalServers": totalServers, "totalBackups": jobs, "totalBackupJobs": jobs,
		"secondsSinceLastBackup": seconds, "totalBackupSize": source,
		"totalStorageUsed": storage, "totalUploadedSize": uploaded,
	})
}

func statusTitle(status string) string {
	switch status {
	case RunSuccess:
		return "Success"
	case RunWarning:
		return "Warning"
	case RunFailed:
		return "Error"
	case RunInterrupted:
		return "Interrupted"
	default:
		return "Running"
	}
}

func (s *Server) handleAPILastBackup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeJSONError(w, http.StatusNotFound, "server not found")
		return
	}
	viewer := viewerFromCtx(r)
	machines, _, _, err := s.visibleMachines(ctx, viewer)
	if err != nil {
		s.apiLoadError(w, "last backup machines", err)
		return
	}
	var found *Machine
	for i := range machines {
		m := &machines[i]
		if strings.EqualFold(m.MachineName, name) || strings.EqualFold(m.Alias, name) || m.ReportedMachineID == name || m.ID == name {
			found = m
			break
		}
	}
	if found == nil {
		writeJSONError(w, http.StatusNotFound, "server not found")
		return
	}
	filter := RunFilter{MachineID: found.ID, Limit: 1}
	if !viewer.All && !viewer.FullMachineIDs[found.ID] {
		prefix := found.ID + "\x00"
		for key := range viewer.Backups {
			if strings.HasPrefix(key, prefix) {
				filter.BackupIDs = append(filter.BackupIDs, strings.TrimPrefix(key, prefix))
			}
		}
		if len(filter.BackupIDs) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"server": found.DisplayName(), "latest_backup": nil})
			return
		}
	}
	runs, err := s.store.ListRuns(ctx, filter)
	if err != nil {
		s.apiLoadError(w, "last backup run", err)
		return
	}
	latest := map[string]any(nil)
	if len(runs) > 0 {
		run := runs[0]
		latest = map[string]any{
			"name": run.BackupName, "status": statusTitle(run.Status), "date": run.StartedAt,
			"duration": durationShort(run.Duration()), "uploadedSize": run.UploadedBytes,
			"backup_list_count": run.AvailableCount, "storageSize": run.StorageBytes,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"server": found.DisplayName(), "latest_backup": latest})
}

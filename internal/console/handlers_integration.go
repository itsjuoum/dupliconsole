package console

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func writeIntegrationError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": message, "code": status}})
}

func (s *Server) authenticateIntegration(w http.ResponseWriter, r *http.Request, scope string) (APIKey, bool) {
	raw := strings.TrimSpace(requestAPIKey(r))
	if raw == "" {
		writeIntegrationError(w, http.StatusUnauthorized, "The API key is missing")
		return APIKey{}, false
	}
	now := time.Now().UTC()
	k, err := s.store.FindAPIKey(r.Context(), raw, now)
	if err != nil {
		writeIntegrationError(w, http.StatusUnauthorized, "The API key is unknown, revoked or expired")
		return APIKey{}, false
	}
	if scope != "" && !apiKeyHasScope(k, scope) {
		writeIntegrationError(w, http.StatusForbidden, fmt.Sprintf("The API key does not have the required scope %q", scope))
		return APIKey{}, false
	}
	if !s.apiKeyAllowed(k, now) {
		w.Header().Set("Retry-After", "60")
		writeIntegrationError(w, http.StatusTooManyRequests, "API key rate limit exceeded")
		return APIKey{}, false
	}
	return k, true
}

func integrationCursor(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte("v1:" + strconv.Itoa(offset)))
}

func parseIntegrationPaging(w http.ResponseWriter, r *http.Request) (limit, offset int, ok bool) {
	limit = 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			writeIntegrationError(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return 0, 0, false
		}
		limit = n
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("cursor")); raw != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil || !strings.HasPrefix(string(decoded), "v1:") {
			writeIntegrationError(w, http.StatusBadRequest, "invalid cursor")
			return 0, 0, false
		}
		n, err := strconv.Atoi(strings.TrimPrefix(string(decoded), "v1:"))
		if err != nil || n < 0 {
			writeIntegrationError(w, http.StatusBadRequest, "invalid cursor")
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}

func integrationTimestamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func integrationCaseKind(problem string) string {
	switch problem {
	case "backup_failed":
		return "BackupFailed"
	case "backup_warning":
		return "BackupWarning"
	case "backup_missed":
		return "MissedBackup"
	case "backup_abnormality":
		return "Abnormality"
	case "restore_test_failed":
		return "RestoreTestFailed"
	case "restore_test_overdue":
		return "RestoreTestOverdue"
	default:
		return categoryTitle(problem)
	}
}

func integrationResolvedBy(reason string) any {
	if v := resolvedByForReason(reason); v != "" {
		return v
	}
	return nil
}

func (s *Server) integrationAlertDTO(c AlertCase, machineRef, orgID, orgName, base string) map[string]any {
	state := "Open"
	if c.Status == CaseResolved {
		state = "Resolved"
	}
	var resolvedAt, ackAt, resolvedBy, ackBy, ackRef any
	if c.ResolvedAt != nil {
		resolvedAt = integrationTimestamp(*c.ResolvedAt)
		resolvedBy = integrationResolvedBy(c.ResolvedReason)
	}
	if c.AcknowledgedAt != nil {
		ackAt = integrationTimestamp(*c.AcknowledgedAt)
		ackBy = c.AcknowledgedBy
		ackRef = c.AcknowledgedRef
	}
	return map[string]any{
		"id": fmt.Sprintf("alc_%d", c.ID), "organizationId": defaultString(orgID, DefaultOrganizationID), "organizationName": defaultString(orgName, "DupliConsole"),
		"machineId": machineRef, "machineName": c.MachineName,
		"backupId": c.BackupID, "backupName": c.BackupName,
		"kind": integrationCaseKind(c.Problem), "state": state,
		"incident": c.Incident, "openedAt": integrationTimestamp(c.OpenedAt),
		"occurrences": c.Reports, "lastOccurrenceAt": integrationTimestamp(c.LastReportedAt),
		"resolvedAt": resolvedAt, "resolvedBy": resolvedBy,
		"consoleUrl":     base + "/cases/" + strconv.FormatInt(c.ID, 10),
		"acknowledgedAt": ackAt, "acknowledgedBy": ackBy, "acknowledgedReference": ackRef,
	}
}

type integrationMachineSnapshot struct {
	latestRuns      map[string]Run
	lastSuccess     map[string]Run
	restoreStatuses map[string][]RestoreTestJobStatus
	openCases       map[string]int
}

func (s *Server) loadIntegrationMachineSnapshot(ctx context.Context, machines []Machine, now time.Time) (*integrationMachineSnapshot, error) {
	snap := &integrationMachineSnapshot{}
	ids := make([]string, 0, len(machines))
	for _, m := range machines {
		ids = append(ids, m.ID)
	}
	var err error
	if snap.restoreStatuses, err = s.store.RestoreTestStatusesForMachines(ctx, machines, now); err != nil {
		return nil, err
	}
	if snap.latestRuns, err = s.store.LatestRunsByMachines(ctx, ids); err != nil {
		return nil, err
	}
	if snap.lastSuccess, err = s.store.LatestSuccessfulRunsByMachines(ctx, ids); err != nil {
		return nil, err
	}
	if snap.openCases, err = s.store.OpenCaseCountsByMachine(ctx, ids); err != nil {
		return nil, err
	}
	return snap, nil
}

func integrationMachineUpdatedAt(m Machine, snap *integrationMachineSnapshot) time.Time {
	var updated time.Time
	if m.LastSeenAt != nil {
		updated = *m.LastSeenAt
	}
	for _, st := range snap.restoreStatuses[m.ID] {
		if latest, ok := snap.latestRuns[runKey(m.ID, st.BackupID)]; ok && latest.UpdatedAt.After(updated) {
			updated = latest.UpdatedAt
		}
	}
	if updated.IsZero() {
		updated = m.ApprovedAt
	}
	return updated
}

func (s *Server) integrationMachineDTO(m Machine, connected map[string]bool, orgBase integrationOrgBase, base string, snap *integrationMachineSnapshot, now time.Time) map[string]any {
	statuses := snap.restoreStatuses[m.ID]
	var backups []map[string]any
	var lastSuccess *time.Time
	var updated time.Time
	if m.LastSeenAt != nil {
		updated = *m.LastSeenAt
	}
	for _, st := range statuses {
		key := runKey(m.ID, st.BackupID)
		latest, hasLatest := snap.latestRuns[key]
		backup := map[string]any{
			"id": st.BackupID, "name": defaultString(st.BackupName, st.BackupID), "lastStatus": "Unknown",
		}
		if hasLatest {
			switch latest.Status {
			case RunSuccess:
				backup["lastStatus"] = "Success"
			case RunWarning:
				backup["lastStatus"] = "Warning"
			case RunFailed, RunInterrupted:
				backup["lastStatus"] = "Failed"
			}
			backup["lastReportAt"] = integrationTimestamp(latest.StartedAt)
			backup["sourceBytes"] = latest.BytesTotal
			backup["destinationBytes"] = latest.StorageBytes
			if latest.ErrorMessage != "" {
				backup["summary"] = latest.ErrorMessage
			} else {
				backup["summary"] = fmt.Sprintf("Last report: %s", statusTitle(latest.Status))
			}
			if latest.UpdatedAt.After(updated) {
				updated = latest.UpdatedAt
			}
		}
		rt := map[string]any{"overdue": st.Overdue}
		if st.LastTest != nil {
			rt["lastTestAt"] = integrationTimestamp(st.LastTest.EndedAt)
			rt["lastTestStatus"] = restoreTestOfficialStatus(st.LastTest.Status)
		}
		if st.LastPassAt != nil {
			rt["lastPassedAt"] = integrationTimestamp(*st.LastPassAt)
		}
		if st.DueAt != nil {
			rt["dueAt"] = integrationTimestamp(*st.DueAt)
		}
		backup["restoreTest"] = rt
		if success, ok := snap.lastSuccess[key]; ok {
			at := success.UpdatedAt
			if success.EndedAt != nil {
				at = *success.EndedAt
			}
			if lastSuccess == nil || at.After(*lastSuccess) {
				copy := at
				lastSuccess = &copy
			}
		}
		backups = append(backups, backup)
	}
	var lastOnline any
	if m.LastSeenAt != nil {
		lastOnline = integrationTimestamp(*m.LastSeenAt)
	}
	var lastSuccessAny any
	if lastSuccess != nil {
		lastSuccessAny = integrationTimestamp(*lastSuccess)
	}
	if updated.IsZero() {
		updated = m.ApprovedAt
	}
	orgID, orgName := orgBase.machineOrg(m)
	return map[string]any{
		"id": defaultString(m.ReportedMachineID, m.ID), "organizationId": orgID, "organizationName": orgName,
		"name": m.DisplayName(), "operatingSystem": m.OS, "hostnameSuffix": "",
		"clientVersion": m.Version, "tags": nonNil(m.Tags), "online": connected[m.ID],
		"lastOnlineAt": lastOnline, "licensed": true, "lastSuccessfulBackupAt": lastSuccessAny,
		"backups": backups, "openAlertCount": snap.openCases[m.ID], "updatedAt": integrationTimestamp(updated),
		"consoleUrl": base + "/machines/" + m.ID,
	}
}
func restoreTestOfficialStatus(status string) string {
	switch status {
	case RestoreTestPassed:
		return "Passed"
	case RestoreTestWarning:
		return "Warning"
	default:
		return "Failed"
	}
}

func (s *Server) handleCreateIntegrationKey(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	label := cleanField(r.PostForm.Get("label"), 80)
	if label == "" {
		s.redirect(w, r, "/settings#integration-keys", map[string][]string{"err": {"integration_key_label"}})
		return
	}
	allowed := map[string]bool{"machines.read": true, "alerts.read": true, "alerts.acknowledge": true}
	var scopes []string
	seen := map[string]bool{}
	for _, raw := range r.PostForm["integration_scopes"] {
		scope := strings.TrimSpace(raw)
		if allowed[scope] && !seen[scope] {
			seen[scope] = true
			scopes = append(scopes, scope)
		}
	}
	if len(scopes) == 0 {
		s.redirect(w, r, "/settings#integration-keys", map[string][]string{"err": {"integration_key_scope"}})
		return
	}
	days, err := strconv.Atoi(defaultString(strings.TrimSpace(r.PostForm.Get("expiry_days")), "0"))
	if err != nil || (days != 0 && days != 30 && days != 90 && days != 365) {
		s.redirect(w, r, "/settings#integration-keys", map[string][]string{"err": {"integration_key_expiry"}})
		return
	}
	now := time.Now().UTC()
	var expires *time.Time
	if days > 0 {
		t := now.AddDate(0, 0, days)
		expires = &t
	}
	raw := "dci_" + newSessionToken()
	prefix := raw[:12]
	orgID := viewerFromCtx(r).OrganizationID
	if orgID == "" {
		orgID = DefaultOrganizationID
	}
	if _, err := s.store.CreateAPIKey(ctx, APIKey{
		Label: label, Prefix: prefix, Scope: strings.Join(scopes, ","), OrganizationID: orgID, ExpiresAt: expires,
	}, sha256Hex(raw), now); err != nil {
		http.Error(w, "could not create integration key", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", fmt.Sprintf("Integration API key created: %s (%s)", label, strings.Join(scopes, " ")), now)
	reveal := s.putReveal(raw, label, now)
	s.redirect(w, r, "/settings", map[string][]string{"reveal_key": {reveal}, "ok": {"integration_key_created"}})
}

func (s *Server) handleIntegrationIdentity(w http.ResponseWriter, r *http.Request) {
	k, ok := s.authenticateIntegration(w, r, "")
	if !ok {
		return
	}
	orgBase, ok := s.loadIntegrationOrgBase(r.Context(), w, k)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organizationId": orgBase.keyOrgID, "organizationName": defaultString(orgBase.keyOrg.Name, "DupliConsole"),
		"integrationApiKeyId": k.Prefix + "…", "scopes": k.Scopes(),
	})
}

func (s *Server) handleIntegrationOrganizations(w http.ResponseWriter, r *http.Request) {
	key, ok := s.authenticateIntegration(w, r, "machines.read")
	if !ok {
		return
	}
	limit, offset, ok := parseIntegrationPaging(w, r)
	if !ok {
		return
	}
	orgBase, ok := s.loadIntegrationOrgBase(r.Context(), w, key)
	if !ok {
		return
	}
	ids := organizationSubtree(orgBase.list, orgBase.keyOrgID)
	var orgs []map[string]any
	for _, id := range ids {
		o, exists := orgBase.byID[id]
		if !exists {
			continue
		}
		var parent any
		if o.ParentID != "" && orgBase.keySubtree[o.ParentID] {
			parent = o.ParentID
		}
		orgs = append(orgs, map[string]any{"id": o.ID, "name": o.Name, "parentOrganizationId": parent})
	}
	page, next := integrationSlice(orgs, limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{"data": page, "nextCursor": next})
}

func integrationSlice[T any](items []T, limit, offset int) ([]T, any) {
	if offset > len(items) {
		offset = len(items)
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	page := items[offset:end]
	var next any
	if end < len(items) {
		next = integrationCursor(end)
	}
	return page, next
}

func (s *Server) handleIntegrationMachines(w http.ResponseWriter, r *http.Request) {
	key, ok := s.authenticateIntegration(w, r, "machines.read")
	if !ok {
		return
	}
	limit, offset, ok := parseIntegrationPaging(w, r)
	if !ok {
		return
	}
	orgBase, ok := s.loadIntegrationOrgBase(r.Context(), w, key)
	if !ok {
		return
	}
	allowedOrgs, ok := orgBase.listScope(w, r)
	if !ok {
		return
	}
	var updatedSince time.Time
	if raw := strings.TrimSpace(r.URL.Query().Get("updatedSince")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeIntegrationError(w, http.StatusBadRequest, "updatedSince must be an ISO 8601 time")
			return
		}
		updatedSince = t.UTC()
	}
	ctx := r.Context()
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load machines")
		return
	}
	sort.SliceStable(machines, func(i, j int) bool {
		return strings.ToLower(machines[i].DisplayName()) < strings.ToLower(machines[j].DisplayName())
	})
	connected := s.hub.ConnectedIDs()
	base := s.cfg.ExternalBase(r)
	var candidates []Machine
	for _, m := range machines {
		if allowedOrgs[machineOrganizationID(m)] {
			candidates = append(candidates, m)
		}
	}
	now := time.Now().UTC()
	snap, err := s.loadIntegrationMachineSnapshot(ctx, candidates, now)
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load machine state")
		return
	}
	var out []map[string]any
	for _, m := range candidates {
		if !updatedSince.IsZero() && integrationMachineUpdatedAt(m, snap).Before(updatedSince) {
			continue
		}
		out = append(out, s.integrationMachineDTO(m, connected, orgBase, base, snap, now))
	}
	page, next := integrationSlice(out, limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{"data": page, "nextCursor": next, "asOf": integrationTimestamp(time.Now().UTC())})
}

func (s *Server) handleIntegrationMachine(w http.ResponseWriter, r *http.Request) {
	key, ok := s.authenticateIntegration(w, r, "machines.read")
	if !ok {
		return
	}
	ctx := r.Context()
	orgBase, ok := s.loadIntegrationOrgBase(ctx, w, key)
	if !ok {
		return
	}
	ref := strings.TrimSpace(r.PathValue("machineId"))
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load machines")
		return
	}
	var found *Machine
	for i := range machines {
		if !orgBase.keySubtree[machineOrganizationID(machines[i])] {
			continue
		}
		if machines[i].ID == ref || machines[i].ReportedMachineID == ref {
			found = &machines[i]
			break
		}
	}
	if found == nil {
		writeIntegrationError(w, http.StatusNotFound, "machine not found")
		return
	}
	base := s.cfg.ExternalBase(r)
	now := time.Now().UTC()
	snap, err := s.loadIntegrationMachineSnapshot(ctx, []Machine{*found}, now)
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load machine state")
		return
	}
	dto := s.integrationMachineDTO(*found, s.hub.ConnectedIDs(), orgBase, base, snap, now)
	openAlerts := []map[string]any{}
	if apiKeyHasScope(key, "alerts.read") {
		cases, _ := s.store.ListCases(ctx, CaseFilter{Status: CaseOpen, MachineIDs: []string{found.ID}, Limit: 200})
		for _, c := range cases {
			openAlerts = append(openAlerts, map[string]any{
				"id": fmt.Sprintf("alc_%d", c.ID), "kind": integrationCaseKind(c.Problem), "state": "Open",
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"machine": dto, "openAlerts": openAlerts})
}

func (s *Server) handleIntegrationAlerts(w http.ResponseWriter, r *http.Request) {
	key, ok := s.authenticateIntegration(w, r, "alerts.read")
	if !ok {
		return
	}
	limit, offset, ok := parseIntegrationPaging(w, r)
	if !ok {
		return
	}
	orgBase, ok := s.loadIntegrationOrgBase(r.Context(), w, key)
	if !ok {
		return
	}
	allowedOrgs, ok := orgBase.listScope(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	status := CaseOpen
	switch state {
	case "", "open":
		status = CaseOpen
	case "resolved":
		status = CaseResolved
	case "all":
		status = ""
	default:
		writeIntegrationError(w, http.StatusBadRequest, "state must be open, resolved or all")
		return
	}
	var openedSince time.Time
	if raw := strings.TrimSpace(r.URL.Query().Get("openedSince")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeIntegrationError(w, http.StatusBadRequest, "openedSince must be an ISO 8601 time")
			return
		}
		openedSince = t.UTC()
	}
	machineFilter := strings.TrimSpace(r.URL.Query().Get("machineId"))
	machineRefs := map[string]string{}
	machineOrgs := map[string]Machine{}
	machines, _ := s.store.ListMachines(ctx)
	for _, m := range machines {
		machineRefs[m.ID] = defaultString(m.ReportedMachineID, m.ID)
		machineOrgs[m.ID] = m
	}
	cases, err := s.store.ListCases(ctx, CaseFilter{Status: status, Limit: 500})
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load alerts")
		return
	}
	base := s.cfg.ExternalBase(r)
	var out []map[string]any
	for _, c := range cases {
		m, hasMachine := machineOrgs[c.MachineID]
		if !hasMachine || !allowedOrgs[machineOrganizationID(m)] {
			continue
		}
		if machineFilter != "" && c.MachineID != machineFilter && machineRefs[c.MachineID] != machineFilter {
			continue
		}
		if !openedSince.IsZero() && c.OpenedAt.Before(openedSince) {
			continue
		}
		ref := machineRefs[c.MachineID]
		if ref == "" {
			ref = c.MachineID
		}
		orgID, orgName := orgBase.machineOrg(m)
		out = append(out, s.integrationAlertDTO(c, ref, orgID, orgName, base))
	}
	page, next := integrationSlice(out, limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{"data": page, "nextCursor": next})
}

func (s *Server) handleIntegrationAcknowledge(w http.ResponseWriter, r *http.Request) {
	key, ok := s.authenticateIntegration(w, r, "alerts.acknowledge")
	if !ok {
		return
	}
	orgBase, ok := s.loadIntegrationOrgBase(r.Context(), w, key)
	if !ok {
		return
	}
	rawID := strings.TrimPrefix(strings.TrimSpace(r.PathValue("alertId")), "alc_")
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeIntegrationError(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	body, err := readBounded(w, r, 64<<10)
	if err != nil {
		writeIntegrationError(w, http.StatusBadRequest, "request body is too large")
		return
	}
	var req struct {
		Reference string `json:"reference"`
		Note      string `json:"note"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeIntegrationError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if len(req.Reference) > 200 || len(req.Note) > 500 {
		writeIntegrationError(w, http.StatusBadRequest, "reference must be at most 200 characters and note at most 500")
		return
	}
	existing, err := s.store.GetCase(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeIntegrationError(w, http.StatusNotFound, "alert case not found")
		return
	} else if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load alert")
		return
	}
	machines, _ := s.store.ListMachines(r.Context())
	var machine Machine
	foundMachine := false
	for _, m := range machines {
		if m.ID == existing.MachineID {
			machine, foundMachine = m, true
			break
		}
	}
	if !foundMachine || !orgBase.keySubtree[machineOrganizationID(machine)] {
		writeIntegrationError(w, http.StatusNotFound, "alert case not found")
		return
	}
	now := time.Now().UTC()
	if err := s.store.AcknowledgeCase(r.Context(), id, "Integration", req.Reference, now); errors.Is(err, ErrNotFound) {
		writeIntegrationError(w, http.StatusNotFound, "alert case not found")
		return
	} else if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not acknowledge alert")
		return
	}
	_ = s.store.AddEvent(r.Context(), "info", "alert", "", fmt.Sprintf("Alert case #%d acknowledged via integration API", id), now)
	c, _ := s.store.GetCase(r.Context(), id)
	ref := defaultString(machine.ReportedMachineID, machine.ID)
	orgID, orgName := orgBase.machineOrg(machine)
	writeJSON(w, http.StatusOK, s.integrationAlertDTO(c, ref, orgID, orgName, s.cfg.ExternalBase(r)))
}

func integrationAlertEventKey(kind string) string {
	if strings.HasPrefix(kind, "restore_test") {
		switch kind {
		case "restore_test_failed":
			return "restoretest.received.failed"
		case "restore_test_warning":
			return "restoretest.received.warning"
		case "restore_test_passed":
			return "restoretest.received.success"
		case "restore_test_overdue":
			return "restoretest.overdue"
		}
	}
	return eventKeyForAlertKind(kind)
}

func integrationEventSeverity(eventKey string) string {
	switch eventKey {
	case "backupreport.received.success", "restoretest.received.success", "alert.resolved":
		return "Info"
	case "backupreport.received.failed", "restoretest.received.failed":
		return "Critical"
	default:
		return "Warning"
	}
}

func (s *Server) handleIntegrationEvents(w http.ResponseWriter, r *http.Request) {
	key, ok := s.authenticateIntegration(w, r, "alerts.read")
	if !ok {
		return
	}
	limit, offset, ok := parseIntegrationPaging(w, r)
	if !ok {
		return
	}
	orgBase, ok := s.loadIntegrationOrgBase(r.Context(), w, key)
	if !ok {
		return
	}
	allowedOrgs, ok := orgBase.listScope(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var since time.Time
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeIntegrationError(w, http.StatusBadRequest, "since must be an ISO 8601 time")
			return
		}
		since = t.UTC()
	}
	base := s.cfg.ExternalBase(r)
	machineRefs := map[string]string{}
	machineNames := map[string]string{}
	machineOrgs := map[string]Machine{}
	machines, _ := s.store.ListMachines(ctx)
	var allowedMachineIDs []string
	for _, m := range machines {
		machineRefs[m.ID] = defaultString(m.ReportedMachineID, m.ID)
		machineNames[m.ID] = m.DisplayName()
		machineOrgs[m.ID] = m
		if allowedOrgs[machineOrganizationID(m)] {
			allowedMachineIDs = append(allowedMachineIDs, m.ID)
		}
	}
	refs, hasMore, err := s.store.ListIntegrationEventRefs(ctx, allowedMachineIDs, since, limit, offset)
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load events")
		return
	}
	var caseIDs, alertIDs []int64
	for _, ref := range refs {
		switch ref.Kind {
		case "case":
			caseIDs = append(caseIDs, ref.ID)
		case "alert":
			alertIDs = append(alertIDs, ref.ID)
		}
	}
	caseEvents, err := s.store.IntegrationCaseEventsByIDs(ctx, caseIDs)
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load events")
		return
	}
	alerts, err := s.store.AlertsByIDs(ctx, alertIDs)
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load events")
		return
	}
	var page []map[string]any
	for _, ref := range refs {
		switch ref.Kind {
		case "case":
			env, ok := caseEvents[ref.ID]
			if !ok {
				continue
			}
			m, hasMachine := machineOrgs[env.Case.MachineID]
			if !hasMachine || !allowedOrgs[machineOrganizationID(m)] {
				continue
			}
			eventKey := "alert.opened"
			switch env.Event.Kind {
			case caseRepeated:
				eventKey = "alert.repeated"
			case caseResolvedKind:
				eventKey = "alert.resolved"
			}
			orgID, _ := orgBase.machineOrg(m)
			summary := env.Case.Title
			machineRef := machineRefs[env.Case.MachineID]
			if machineRef == "" {
				machineRef = env.Case.MachineID
			}
			sourceEventKey := caseEventSourceKey(env.Case.Problem, env.Event.Kind, env.Event.Source, env.Case.ResolvedReason)
			var sourceKey any
			if sourceEventKey != "" {
				sourceKey = sourceEventKey
			}
			var sourceID any
			if env.Event.SourceID != "" {
				sourceID = env.Event.SourceID
			}
			caseData := map[string]any{
				"eventKey": eventKey, "organizationId": orgID, "alertCaseId": fmt.Sprintf("alc_%d", env.Case.ID),
				"incident": env.Event.Incident, "kind": integrationCaseKind(env.Case.Problem),
				"machineId": machineRef, "machineName": env.Case.MachineName,
				"backupId": env.Case.BackupID, "backupName": env.Case.BackupName,
				"occurrences": env.Event.Incident, "sourceEventKey": sourceKey, "sourceId": sourceID,
				"occurredAt": integrationTimestamp(env.Event.Time),
				"openedAt":   integrationTimestamp(env.Case.OpenedAt),
			}
			if eventKey == "alert.resolved" {
				caseData["resolvedBy"] = integrationResolvedBy(env.Case.ResolvedReason)
				caseData["resolvedReason"] = env.Case.ResolvedReason
			}
			page = append(page, map[string]any{
				"schemaVersion": 1, "id": fmt.Sprintf("not_case_%d", env.Event.ID), "eventKey": eventKey,
				"severity": integrationEventSeverity(eventKey), "occurredAt": integrationTimestamp(env.Event.Time),
				"organization": orgBase.orgObject(orgID),
				"machine":      map[string]any{"id": machineRef, "name": env.Case.MachineName},
				"backup":       map[string]any{"id": env.Case.BackupID, "name": env.Case.BackupName},
				"summary":      summary, "consoleUrl": base + "/cases/" + strconv.FormatInt(env.Case.ID, 10),
				"data": caseData,
			})
		case "alert":
			a, ok := alerts[ref.ID]
			if !ok {
				continue
			}
			m, hasMachine := machineOrgs[a.MachineID]
			if !hasMachine || !allowedOrgs[machineOrganizationID(m)] {
				continue
			}
			orgID, _ := orgBase.machineOrg(m)
			eventKey := integrationAlertEventKey(a.Kind)
			machineRef := machineRefs[a.MachineID]
			if machineRef == "" {
				machineRef = a.MachineID
			}
			name := machineNames[a.MachineID]
			if name == "" {
				name = a.MachineName
			}
			var machine, backup any
			if a.MachineID != "" {
				machine = map[string]any{"id": machineRef, "name": name}
			}
			if a.BackupID != "" {
				backup = map[string]any{"id": a.BackupID, "name": a.BackupName}
			}
			page = append(page, map[string]any{
				"schemaVersion": 1, "id": fmt.Sprintf("not_alert_%d", a.ID), "eventKey": eventKey,
				"severity": integrationEventSeverity(eventKey), "occurredAt": integrationTimestamp(a.CreatedAt),
				"organization": orgBase.orgObject(orgID),
				"machine":      machine, "backup": backup, "summary": a.Title, "consoleUrl": base + "/alerts",
				"data": map[string]any{
					"eventKey": eventKey, "organizationId": orgID, "kind": a.Kind,
					"machineId": machineRef, "machineName": name, "backupId": a.BackupID, "backupName": a.BackupName,
					"alertId": a.ID, "title": a.Title, "detail": a.Detail,
					"occurredAt": integrationTimestamp(a.CreatedAt),
				},
			})
		}
	}
	var nextVal any
	if hasMore {
		nextVal = integrationCursor(offset + limit)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": page, "nextCursor": nextVal, "hasMore": hasMore})
}

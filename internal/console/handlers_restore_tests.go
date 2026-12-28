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

var restoreIntervalUnits = map[string]int{"minutes": 1, "hours": 60, "days": 1440, "weeks": 10080}

func parseDurationField(value, unit string, allowEmpty bool) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		if allowEmpty {
			return 0, nil
		}
		return 0, errors.New("duration value is required")
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		return 0, errors.New("duration value must be a positive number")
	}
	mult, ok := restoreIntervalUnits[strings.TrimSpace(unit)]
	if !ok {
		return 0, errors.New("unknown duration unit")
	}
	if n > 5256000/mult {
		return 0, errors.New("duration is too long")
	}
	return n * mult, nil
}

func durationForm(minutes int) (int, string) {
	switch {
	case minutes > 0 && minutes%10080 == 0:
		return minutes / 10080, "weeks"
	case minutes > 0 && minutes%1440 == 0:
		return minutes / 1440, "days"
	case minutes > 0 && minutes%60 == 0:
		return minutes / 60, "hours"
	default:
		return minutes, "minutes"
	}
}

func parseRestorePolicyForm(r *http.Request, ctx context.Context, store *Store) (RestoreTestPolicy, error) {
	p := RestoreTestPolicy{
		Name:           cleanField(r.PostForm.Get("name"), 120),
		Enabled:        r.PostForm.Get("enabled") == "1",
		AlertOverdue:   r.PostForm.Get("alert_overdue") == "1",
		RunOnConnect:   r.PostForm.Get("run_on_connect") == "1",
		SendFrequency:  r.PostForm.Get("send_frequency") == "1",
		MachinePattern: cleanField(r.PostForm.Get("machine_pattern"), 1000),
		BackupPattern:  cleanField(r.PostForm.Get("backup_pattern"), 1000),
	}
	if p.Name == "" {
		return p, errors.New("policy name is required")
	}
	interval, err := parseDurationField(r.PostForm.Get("interval_value"), r.PostForm.Get("interval_unit"), false)
	if err != nil || interval < 60 {
		return p, errors.New("interval must be at least one hour")
	}
	p.IntervalMinutes = interval
	freqRaw := strings.TrimSpace(r.PostForm.Get("frequency_value"))
	if freqRaw != "" {
		freq, err := parseDurationField(freqRaw, r.PostForm.Get("frequency_unit"), true)
		if err != nil || freq <= 0 || freq >= interval {
			return p, errors.New("test frequency must be shorter than the interval")
		}
		p.FrequencyMinutes = freq
	}
	machines, err := store.ListMachines(ctx)
	if err != nil {
		return p, err
	}
	known := map[string]bool{}
	for _, m := range machines {
		known[m.ID] = true
	}
	seenMachine := map[string]bool{}
	for _, id := range r.PostForm["machine_ids"] {
		id = strings.TrimSpace(id)
		if id == "" || seenMachine[id] || !known[id] {
			continue
		}
		seenMachine[id] = true
		p.Machines = append(p.Machines, id)
	}
	seenBackup := map[string]bool{}
	for _, raw := range r.PostForm["backup_refs"] {
		machineID, backupID, ok := strings.Cut(strings.TrimSpace(raw), "|")
		if !ok || !known[machineID] || strings.TrimSpace(backupID) == "" {
			continue
		}
		key := machineID + "|" + backupID
		if seenBackup[key] {
			continue
		}
		seenBackup[key] = true
		p.Backups = append(p.Backups, RestoreTestBackupRef{MachineID: machineID, BackupID: backupID})
	}
	return p, nil
}

func restorePolicyViewFor(ctx context.Context, store *Store, p RestoreTestPolicy) restorePolicyView {
	iv, iu := durationForm(p.IntervalMinutes)
	fv, fu := "", "days"
	if p.FrequencyMinutes > 0 {
		fvInt, fuStr := durationForm(p.FrequencyMinutes)
		fv, fu = strconv.Itoa(fvInt), fuStr
	}
	v := restorePolicyView{
		RestoreTestPolicy: p, IntervalValue: iv, IntervalUnit: iu,
		FrequencyValue: 0, FrequencyUnit: fu,
		IntervalSummary:  durationShort(time.Duration(p.IntervalMinutes) * time.Minute),
		FilterSummary:    "All backups",
		SelectedMachines: map[string]bool{},
		SelectedBackups:  map[string]bool{},
	}
	if fv != "" {
		v.FrequencyValue, _ = strconv.Atoi(fv)
	}
	if p.FrequencyMinutes > 0 {
		v.FrequencySummary = durationShort(time.Duration(p.FrequencyMinutes) * time.Minute)
	} else {
		v.FrequencySummary = "Automatic (" + durationShort(time.Duration(p.EffectiveFrequencyMinutes())*time.Minute) + ")"
	}
	for _, id := range p.Machines {
		v.SelectedMachines[id] = true
	}
	for _, ref := range p.Backups {
		v.SelectedBackups[ref.MachineID+"|"+ref.BackupID] = true
	}
	if p.HasFilters() {
		var parts []string
		if len(p.Machines) > 0 {
			parts = append(parts, fmt.Sprintf("%d machines", len(p.Machines)))
		}
		if len(p.Backups) > 0 {
			parts = append(parts, fmt.Sprintf("%d backups", len(p.Backups)))
		}
		if p.MachinePattern != "" {
			parts = append(parts, "machine pattern "+p.MachinePattern)
		}
		if p.BackupPattern != "" {
			parts = append(parts, "backup pattern "+p.BackupPattern)
		}
		v.FilterSummary = "Filtered: " + strings.Join(parts, ", ")
	}
	var actions []string
	if p.AlertOverdue {
		actions = append(actions, "Alert overdue")
	}
	if p.RunOnConnect {
		actions = append(actions, "Run on connect")
	}
	if p.SendFrequency {
		actions = append(actions, "Send frequency")
	}
	v.ActionSummary = strings.Join(actions, " · ")
	if v.ActionSummary == "" {
		v.ActionSummary = "Track only"
	}
	return v
}

func policyBackupOptions(ctx context.Context, store *Store, machines []Machine) []policyBackupOption {
	var out []policyBackupOption
	for _, m := range machines {
		jobs, err := store.ListJobs(ctx, m.ID)
		if err != nil {
			continue
		}
		for _, j := range jobs {
			out = append(out, policyBackupOption{
				Key:   m.ID + "|" + j.BackupID,
				Label: fmt.Sprintf("%s · %s", m.DisplayName(), defaultString(j.BackupName, j.BackupID)),
			})
		}
	}
	return out
}

func parseRestoreIssues(raw string) []restoreIssueView {
	var items []map[string]any
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil
	}
	out := make([]restoreIssueView, 0, len(items))
	for _, item := range items {
		str := func(keys ...string) string {
			for _, k := range keys {
				for key, val := range item {
					if strings.EqualFold(key, k) {
						switch x := val.(type) {
						case string:
							return x
						case float64:
							return fmt.Sprintf("%v", x)
						case bool:
							return strconv.FormatBool(x)
						}
					}
				}
			}
			return ""
		}
		out = append(out, restoreIssueView{
			Path: str("Path"), Reason: str("Reason"), Expected: str("Expected"), Actual: str("Actual"),
		})
	}
	return out
}

func restoreTestStatusView(rt RestoreTest) (label, class string) {
	switch rt.Status {
	case RestoreTestPassed:
		return "Passed", "success"
	case RestoreTestWarning:
		return "Warnings", "warning"
	default:
		return "Failed", "failed"
	}
}

func toRestoreTestView(rt RestoreTest) restoreTestView {
	label, class := restoreTestStatusView(rt)
	d := rt.EndedAt.Sub(rt.StartedAt)
	if d < 0 {
		d = 0
	}
	return restoreTestView{
		RestoreTest: rt, StatusLabel: label, StatusClass: class,
		Issues: parseRestoreIssues(rt.FailuresJSON), SourceDiffs: parseRestoreIssues(rt.SourceDifferenceJSON),
		Duration: durationShort(d),
	}
}

func toRestoreTestJobView(st RestoreTestJobStatus, now time.Time) restoreTestJobView {
	v := restoreTestJobView{
		BackupID: st.BackupID, BackupName: st.BackupName,
		DueAt: st.DueAt, Overdue: st.Overdue, LastPassAt: st.LastPassAt,
	}
	if st.Policy != nil {
		v.HasPolicy = true
		v.PolicyName = st.Policy.Name
	}
	if st.LastTest != nil {
		v.HasTest = true
		v.TestID = st.LastTest.ID
		at := st.LastTest.EndedAt
		v.TestAt = &at
		v.StatusLabel, v.StatusClass = restoreTestStatusView(*st.LastTest)
	}
	if v.Overdue {
		v.StatusLabel, v.StatusClass = "Overdue", "failed"
	} else if !v.HasTest && v.HasPolicy {
		v.StatusLabel, v.StatusClass = "Not tested", "muted"
	} else if !v.HasTest {
		v.StatusLabel, v.StatusClass = "—", "muted"
	}
	return v
}

func (s *Server) restoreTestsForMachine(ctx context.Context, m Machine, now time.Time) ([]restoreTestJobView, int, *time.Time) {
	statuses, err := s.store.RestoreTestStatusesForMachine(ctx, m, now)
	if err != nil {
		return nil, 0, nil
	}
	var out []restoreTestJobView
	var last *time.Time
	overdue := 0
	for _, st := range statuses {
		v := toRestoreTestJobView(st, now)
		if st.Overdue {
			overdue++
		}
		if v.TestAt != nil && (last == nil || v.TestAt.After(*last)) {
			at := *v.TestAt
			last = &at
		}
		out = append(out, v)
	}
	return out, overdue, last
}

func restoreTestMachineSummary(ctx context.Context, s *Server, m Machine, now time.Time, viewer Viewer) (label, class string, overdue int, last *time.Time) {
	statuses, err := s.store.RestoreTestStatusesForMachine(ctx, m, now)
	if err != nil {
		return "—", "muted", 0, nil
	}
	var latest *RestoreTest
	for i := range statuses {
		st := statuses[i]
		if viewer.Restricted() && !viewer.AllowsBackupID(m.ID, st.BackupID) {
			continue
		}
		if st.Overdue {
			overdue++
		}
		if st.LastTest != nil && (latest == nil || st.LastTest.EndedAt.After(latest.EndedAt)) {
			latest = st.LastTest
		}
	}
	if overdue > 0 {
		return fmt.Sprintf("%d overdue", overdue), "warning", overdue, last
	}
	if latest != nil {
		l, c := restoreTestStatusView(*latest)
		at := latest.EndedAt
		return l, c, 0, &at
	}
	return "—", "muted", 0, nil
}

func supportsRestoreTest(m Machine) bool {
	return strings.EqualFold(strings.TrimSpace(m.Metadata["feature:restore-test"]), "true")
}

func (s *Server) pushSettingsToConnected(ctx context.Context) {
	for id := range s.hub.ConnectedIDs() {
		if err := s.hub.PushSettings(ctx, id); err != nil {
			s.log.Warn("push settings after restore policy change", "machine", id, "err", err)
		}
	}
}

func (s *Server) checkRestoreTestPolicies(ctx context.Context, now time.Time) {
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.log.Warn("load machines for restore test policies", "err", err)
		return
	}
	connected := s.hub.ConnectedIDs()
	for _, m := range machines {
		if m.Status != StatusActive {
			continue
		}
		statuses, err := s.store.RestoreTestStatusesForMachine(ctx, m, now)
		if err != nil {
			s.log.Warn("load restore test statuses", "machine", m.ID, "err", err)
			continue
		}
		for _, st := range statuses {
			name := defaultString(st.BackupName, st.BackupID)
			interval := time.Duration(0)
			if st.Policy != nil {
				interval = time.Duration(st.Policy.IntervalMinutes) * time.Minute
			}
			lastReport, _ := s.store.LatestBackupReportTime(ctx, m.ID, st.BackupID)
			stale := !lastReport.IsZero() && interval > 0 && now.Sub(lastReport) > interval+7*24*time.Hour
			if st.Policy == nil || !st.Policy.Enabled {
				_ = s.store.ResolveRestoreOverdueAlerts(ctx, m.ID, st.BackupID, "", now)
				_ = s.store.ResolveCaseProblem(ctx, m.ID, st.BackupID, "restore_test_overdue", "Expired", "restore test policy", "", "No restore test policy applies.", now)
				continue
			}
			if st.Overdue && st.Policy.AlertOverdue && !stale && st.DueAt != nil {
				fp := fmt.Sprintf("restoretest:%s:%s:overdue:%d", m.ID, st.BackupID, st.DueAt.Unix())
				detail := fmt.Sprintf("Backup %s has no passing restore test since %s. Policy %q requires a passing test every %s; it was due %s.",
					name, st.FirstSeen.UTC().Format(time.RFC3339), st.Policy.Name, durationShort(interval), st.DueAt.UTC().Format(time.RFC3339))
				_, _, err := s.store.RaiseAlert(ctx, Alert{
					Fingerprint: fp, Kind: "restore_test_overdue", Severity: "error",
					MachineID: m.ID, BackupID: st.BackupID, BackupName: name,
					Title: "Restore test overdue: " + name, Detail: detail,
				}, now)
				if err != nil {
					s.log.Warn("raise restore test overdue alert", "err", err)
				}
				_ = s.store.ResolveRestoreOverdueAlerts(ctx, m.ID, st.BackupID, fp, now)
			} else {
				_ = s.store.ResolveRestoreOverdueAlerts(ctx, m.ID, st.BackupID, "", now)
				lastTestID := ""
				if st.LastTest != nil {
					lastTestID = st.LastTest.ID
				}
				_ = s.store.ResolveCaseProblem(ctx, m.ID, st.BackupID, "restore_test_overdue", "A passing restore test", "restore test policy", lastTestID, "The backup passed a restore test or is no longer overdue.", now)
			}
			if !st.Policy.RunOnConnect || !connected[m.ID] || !supportsRestoreTest(m) || stale || st.DueAt == nil {
				continue
			}
			threshold := time.Duration(st.Policy.IntervalMinutes/3) * time.Minute
			if now.Before(st.DueAt.Add(-threshold)) {
				continue
			}
			cooldown := 24 * time.Hour
			if third := time.Duration(st.Policy.IntervalMinutes/3) * time.Minute; third > 0 && third < cooldown {
				cooldown = third
			}
			if cooldown < time.Minute {
				cooldown = time.Minute
			}
			key := "restoretest.requested." + m.ID + "." + st.BackupID
			if raw, ok, _ := s.store.GetSetting(ctx, key); ok && raw != "" {
				if last := parseTime(raw); now.Sub(last) < cooldown {
					continue
				}
			}
			if err := s.store.SetSetting(ctx, key, nowText(now)); err != nil {
				s.log.Warn("record restore test request", "err", err)
			}
			runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			queued, rerr := s.hub.RunRestoreTest(runCtx, m.ID, []string{st.BackupID})
			cancel()
			if rerr != nil {
				_ = s.store.AddEvent(ctx, "warning", "restore", m.ID, fmt.Sprintf("Restore test request failed for %s: %v", name, rerr), now)
				continue
			}
			if len(queued) > 0 {
				_ = s.store.AddEvent(ctx, "info", "restore", m.ID, fmt.Sprintf("Restore test requested on connect for %s", name), now)
			}
		}
	}
}

func (s *Server) handleRestorePolicyCreate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	policy, err := parseRestorePolicyForm(r, ctx, s.store)
	if err != nil {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"restore_policy_invalid"}})
		return
	}
	if _, err := s.store.CreateRestoreTestPolicy(ctx, policy, now); err != nil {
		s.pageLoadError(w, r, "create restore policy", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "restore", "", fmt.Sprintf("Restore test policy created: %s", policy.Name), now)
	s.syncRestorePolicyChange(ctx, now)
	s.redirect(w, r, "/alerts", map[string][]string{"ok": {"restore_policy_saved"}})
}

func (s *Server) handleRestorePolicyUpdate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"not_found"}})
		return
	}
	if _, err := s.store.GetRestoreTestPolicy(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		s.pageLoadError(w, r, "restore policy", err)
		return
	}
	policy, err := parseRestorePolicyForm(r, ctx, s.store)
	if err != nil {
		s.redirect(w, r, fmt.Sprintf("/alerts?policy=%d", id), map[string][]string{"err": {"restore_policy_invalid"}})
		return
	}
	policy.ID = id
	if err := s.store.UpdateRestoreTestPolicy(ctx, policy, now); err != nil {
		s.pageLoadError(w, r, "update restore policy", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "restore", "", fmt.Sprintf("Restore test policy updated: %s", policy.Name), now)
	s.syncRestorePolicyChange(ctx, now)
	s.redirect(w, r, "/alerts", map[string][]string{"ok": {"restore_policy_saved"}})
}

func (s *Server) handleRestorePolicyDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.store.DeleteRestoreTestPolicy(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		s.pageLoadError(w, r, "delete restore policy", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "restore", "", "Restore test policy deleted", now)
	s.syncRestorePolicyChange(ctx, now)
	s.redirect(w, r, "/alerts", map[string][]string{"ok": {"restore_policy_deleted"}})
}

func (s *Server) syncRestorePolicyChange(ctx context.Context, now time.Time) {
	s.checkRestoreTestPolicies(ctx, now)
	s.pushSettingsToConnected(ctx)
}

func (s *Server) handleMachineRestoreTest(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	id := r.PathValue("id")
	back := "/machines/" + id + "#restore-tests"
	if r.PostForm.Get("from") == "machines" {
		back = "/machines"
	} else if r.PostForm.Get("from") == "job" {
		if runID := strings.TrimSpace(r.PostForm.Get("run_id")); runID != "" {
			back = "/jobs/" + runID + "#restore-tests"
		}
	}
	m, err := s.store.GetMachine(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "restore test machine", err)
		return
	}
	jobs, err := s.store.ListJobs(ctx, id)
	if err != nil {
		s.pageLoadError(w, r, "restore test jobs", err)
		return
	}
	var ids []string
	name := ""
	if requested := strings.TrimSpace(r.PostForm.Get("backup_id")); requested != "" {
		for _, j := range jobs {
			if j.BackupID == requested {
				ids = []string{requested}
				name = defaultString(j.BackupName, j.BackupID)
				break
			}
		}
		if len(ids) == 0 {
			s.redirect(w, r, back, map[string][]string{"err": {"not_found"}})
			return
		}
	} else {
		for _, j := range jobs {
			ids = append(ids, j.BackupID)
		}
		name = "all backups"
	}
	if len(ids) == 0 {
		s.redirect(w, r, back, map[string][]string{"err": {"restore_test_no_jobs"}})
		return
	}
	runCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	queued, rerr := s.hub.RunRestoreTest(runCtx, m.ID, ids)
	cancel()
	if rerr != nil {
		_ = s.store.AddEvent(ctx, "warning", "restore", m.ID, fmt.Sprintf("Restore test request failed for %s", m.DisplayName()), now)
		code := "restore_test_failed"
		if errors.Is(rerr, ErrMachineOffline) {
			code = "restore_test_offline"
		}
		s.redirect(w, r, back, map[string][]string{"err": {code}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "restore", m.ID, fmt.Sprintf("Restore test requested for %s (%s); queued: %s", m.DisplayName(), name, strings.Join(queued, ", ")), now)
	s.broker.Publish()
	s.redirect(w, r, back, map[string][]string{"ok": {"restore_test_queued"}})
}

func (s *Server) handleRestoreTestView(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rt, err := s.store.GetRestoreTest(ctx, r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		s.renderMessage(w, r, http.StatusNotFound, "Restore test not found", "Restore test not found", "That restore test is not in the retained history.")
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "restore test", err)
		return
	}
	viewer := viewerFromCtx(r)
	if viewer.Restricted() && !viewer.AllowsBackupID(rt.MachineID, rt.BackupID) {
		s.renderMessage(w, r, http.StatusNotFound, "Restore test not found", "Restore test not found", "That restore test is not available to this account.")
		return
	}
	page := restoreTestPage{basePage: s.newBasePage(r, "Restore test", "jobs", false), Test: toRestoreTestView(rt)}
	s.render(w, r, "restore_test.html", page)
}

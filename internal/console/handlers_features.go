package console

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func toConnectorView(c Connector, machineName string) connectorView {
	host := ""
	if u, err := url.Parse(c.URL); err == nil {
		host = u.Host
	}
	return connectorView{MachineID: c.MachineID, MachineName: machineName, URL: c.URL, Host: host, AllowSelfSigned: c.AllowSelfSigned, AllowHTTP: c.AllowHTTP, LastCollectAt: c.LastCollectAt, LastError: c.LastError}
}

func (s *Server) remoteTask(ctx context.Context, machineID string) *remoteTaskView {
	raw, ok, err := s.store.GetSetting(ctx, "remote_task."+machineID)
	if err != nil || !ok || raw == "" {
		return nil
	}
	var t remoteTaskView
	if json.Unmarshal([]byte(raw), &t) != nil || t.TaskID == 0 {
		return nil
	}
	return &t
}

func (s *Server) handleMachineDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	m, err := s.store.GetMachine(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "delete machine", err)
		return
	}
	if s.hub.IsConnected(id) {
		s.hub.Drop(id, "machine deleted")
	}
	if err := s.store.DeleteMachine(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		http.Error(w, "could not delete machine", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "machine", "", fmt.Sprintf("Machine deleted: %s", m.DisplayName()), time.Now().UTC())
	s.broker.Publish()
	s.redirect(w, r, "/machines", map[string][]string{"ok": {"machine_deleted"}})
}

func (s *Server) handleRemoteAction(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	back := "/machines/" + id
	if !s.cfg.EnableRemoteActions {
		s.redirect(w, r, back, map[string][]string{"err": {"remote_disabled"}})
		return
	}
	action := r.PostForm.Get("action")
	if action != "start" && action != "cancel" {
		s.redirect(w, r, back, map[string][]string{"err": {"remote_action"}})
		return
	}
	conn, err := s.store.GetConnector(ctx, id)
	if err != nil {
		s.redirect(w, r, back, map[string][]string{"err": {"remote_connector"}})
		return
	}
	password, err := s.decryptSetting(ctx, conn.Password)
	if err != nil || password == "" {
		s.redirect(w, r, back, map[string][]string{"err": {"remote_connector"}})
		return
	}
	base, err := parseConnectorURL(conn.URL, conn.AllowHTTP)
	if err != nil {
		s.redirect(w, r, back, map[string][]string{"err": {"remote_connector"}})
		return
	}
	client := newDuplicatiConnectorClient(base, conn.AllowSelfSigned)
	actx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	if err := client.login(actx, password); err != nil {
		s.redirect(w, r, back, map[string][]string{"err": {"remote_action"}})
		return
	}
	switch action {
	case "start":
		backupID := strings.TrimSpace(r.PostForm.Get("backup_id"))
		valid := false
		jobs, _ := s.store.ListJobs(ctx, id)
		name := backupID
		for _, j := range jobs {
			if j.BackupID == backupID {
				valid = true
				name = defaultString(j.BackupName, j.BackupID)
				break
			}
		}
		if !valid {
			s.redirect(w, r, back, map[string][]string{"err": {"remote_action"}})
			return
		}
		taskID, err := client.startBackup(actx, backupID)
		if err != nil {
			s.log.Warn("remote start failed", "machine", id, "backup", backupID, "err", err)
			s.redirect(w, r, back, map[string][]string{"err": {"remote_action"}})
			return
		}
		data, _ := json.Marshal(remoteTaskView{TaskID: taskID, BackupID: backupID, BackupName: name, StartedAt: time.Now().UTC()})
		_ = s.store.SetSetting(ctx, "remote_task."+id, string(data))
		_ = s.store.AddEvent(ctx, "info", "remote", id, fmt.Sprintf("Remote start requested for %s (task %d)", name, taskID), time.Now().UTC())
		s.redirect(w, r, back, map[string][]string{"ok": {"remote_started"}})
	case "cancel":
		task := s.remoteTask(ctx, id)
		if task == nil {
			s.redirect(w, r, back, map[string][]string{"err": {"remote_no_task"}})
			return
		}
		if err := client.stopTask(actx, task.TaskID); err != nil {
			s.log.Warn("remote stop failed", "machine", id, "task", task.TaskID, "err", err)
			s.redirect(w, r, back, map[string][]string{"err": {"remote_action"}})
			return
		}
		_ = s.store.DeleteSetting(ctx, "remote_task."+id)
		_ = s.store.AddEvent(ctx, "info", "remote", id, fmt.Sprintf("Remote stop requested for %s (task %d)", task.BackupName, task.TaskID), time.Now().UTC())
		s.redirect(w, r, back, map[string][]string{"ok": {"remote_stopped"}})
	}
}

func (s *Server) handleMachineProfile(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	m, err := s.store.GetMachine(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "machine profile", err)
		return
	}
	alias := cleanField(r.PostForm.Get("alias"), 80)
	notes := cleanField(r.PostForm.Get("notes"), 2000)
	groupName := cleanField(r.PostForm.Get("group_name"), 80)
	orgID := strings.TrimSpace(r.PostForm.Get("organization_id"))
	if orgID != "" {
		if _, err := s.store.GetOrganization(ctx, orgID); err != nil {
			s.redirect(w, r, "/machines/"+id, map[string][]string{"err": {"organization_invalid"}})
			return
		}
	}
	if err := s.store.SetMachineProfile(ctx, id, alias, notes, groupName); err != nil {
		http.Error(w, "could not save profile", http.StatusInternalServerError)
		return
	}
	if orgID != "" {
		if err := s.store.SetMachineOrganization(ctx, id, orgID); err != nil {
			s.redirect(w, r, "/machines/"+id, map[string][]string{"err": {"organization_invalid"}})
			return
		}
	}
	var tags []string
	for _, t := range strings.Split(r.PostForm.Get("tags"), ",") {
		if tag := normalizeTag(t); tag != "" {
			tags = append(tags, tag)
		}
	}
	if err := s.store.SetMachineTags(ctx, id, tags); err != nil {
		http.Error(w, "could not save tags", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "machine", id, fmt.Sprintf("Machine profile updated: %s", m.DisplayName()), time.Now().UTC())
	s.redirect(w, r, "/machines/"+id, map[string][]string{"ok": {"profile"}})
}

func (s *Server) handleJobRule(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	run, err := s.store.GetRun(ctx, r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/jobs", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "job rule", err)
		return
	}
	mode := strings.TrimSpace(r.PostForm.Get("notify_mode"))
	if mode != "" && normalizeNotifyLevel(mode) == "" {
		s.redirect(w, r, "/jobs/"+run.ID, map[string][]string{"err": {"rule"}})
		return
	}
	emailTo, okEmail := validateNotifyOverrides(strings.TrimSpace(r.PostForm.Get("email_to")), strings.TrimSpace(r.PostForm.Get("ntfy_topic")))
	if !okEmail {
		s.redirect(w, r, "/jobs/"+run.ID, map[string][]string{"err": {"rule"}})
		return
	}
	schedule, err1 := strconv.Atoi(defaultString(r.PostForm.Get("schedule_minutes"), "0"))
	tolerance, err2 := strconv.Atoi(defaultString(r.PostForm.Get("tolerance_minutes"), "60"))
	modifiedThreshold, err3 := strconv.ParseInt(defaultString(r.PostForm.Get("modified_files_threshold"), "0"), 10, 64)
	durationPercent, err4 := strconv.Atoi(defaultString(r.PostForm.Get("duration_alert_percent"), "0"))
	scheduleDays, err5 := normalizeScheduleDays(r.PostForm.Get("schedule_days"))
	scheduleTime := strings.TrimSpace(r.PostForm.Get("schedule_time"))
	if scheduleTime != "" {
		if _, err := time.Parse("15:04", scheduleTime); err != nil {
			err5 = err
		}
	}
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || schedule < 0 || schedule > 43200 || tolerance < 0 || tolerance > 10080 || modifiedThreshold < 0 || modifiedThreshold > 1000000000 || durationPercent < 0 || durationPercent > 500 {
		s.redirect(w, r, "/jobs/"+run.ID, map[string][]string{"err": {"rule"}})
		return
	}
	rule := JobRule{
		MachineID: run.MachineID, BackupID: run.BackupID, BackupName: run.BackupName,
		NotifyMode: mode, EmailTo: emailTo, NtfyTopic: strings.TrimSpace(r.PostForm.Get("ntfy_topic")),
		ModifiedFilesThreshold: modifiedThreshold, DurationAlertPercent: durationPercent,
		ScheduleMinutes: schedule, ToleranceMinutes: tolerance, ScheduleDays: scheduleDays, ScheduleTime: scheduleTime,
	}
	if err := s.store.SetJobRule(ctx, rule, time.Now().UTC()); err != nil {
		http.Error(w, "could not save job rule", http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, "/jobs/"+run.ID, map[string][]string{"ok": {"rule"}})
}

func validateNotifyOverrides(emailTo, topic string) (string, bool) {
	if emailTo != "" {
		if _, err := parseRecipients(emailTo); err != nil {
			return "", false
		}
	}
	if topic != "" {
		if len(topic) > 64 || strings.ContainsAny(topic, " \t\r\n/") {
			return "", false
		}
	}
	return emailTo, true
}

func (s *Server) handleMachineNotifyRule(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	if _, err := s.store.GetMachine(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		s.pageLoadError(w, r, "machine notification rule", err)
		return
	}
	level := strings.TrimSpace(r.PostForm.Get("notify_level"))
	if level != "" && normalizeNotifyLevel(level) == "" {
		s.redirect(w, r, "/machines/"+id, map[string][]string{"err": {"rule"}})
		return
	}
	topic := strings.TrimSpace(r.PostForm.Get("ntfy_topic"))
	emailTo, ok := validateNotifyOverrides(strings.TrimSpace(r.PostForm.Get("email_to")), topic)
	if !ok {
		s.redirect(w, r, "/machines/"+id, map[string][]string{"err": {"rule"}})
		return
	}
	rule := MachineNotifyRule{MachineID: id, NotifyLevel: level, EmailTo: emailTo, NtfyTopic: topic}
	if err := s.store.SetMachineNotifyRule(ctx, rule, time.Now().UTC()); err != nil {
		http.Error(w, "could not save machine notification rule", http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, "/machines/"+id, map[string][]string{"ok": {"machine_rule"}})
}

func toAlertView(a Alert) alertView {
	v := alertView{Alert: a, SeverityClass: "warning", StatusClass: "warning"}
	if a.Severity == "error" || a.Severity == "critical" {
		v.SeverityClass = "failed"
	} else if a.Severity == "info" {
		v.SeverityClass = "info"
	}
	switch a.Status {
	case AlertOpen:
		v.StatusClass = "warning"
	case AlertAcknowledged:
		v.StatusClass = "info"
	case AlertResolved:
		v.StatusClass = "success"
	}
	switch a.Kind {
	case "backup_failed":
		v.KindLabel = "Backup failed"
	case "backup_warning":
		v.KindLabel = "Backup warning"
	case "backup_success":
		v.KindLabel = "Backup succeeded"
	case "backup_changed_files":
		v.KindLabel = "Unusual changed files"
	case "backup_slow":
		v.KindLabel = "Slow backup"
	case "backup_overdue":
		v.KindLabel = "Backup overdue"
	case "restore_test_failed":
		v.KindLabel = "Restore test failed"
	case "restore_test_warning":
		v.KindLabel = "Restore test warning"
	case "restore_test_passed":
		v.KindLabel = "Restore test passed"
	case "restore_test_overdue":
		v.KindLabel = "Restore test overdue"
	case "machine_offline":
		v.KindLabel = "Machine offline"
	case "reporting_paused":
		v.KindLabel = "Reporting paused"
	case "settings_failed":
		v.KindLabel = "Settings rejected"
	default:
		v.KindLabel = categoryTitle(a.Kind)
	}
	return v
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	viewer := viewerFromCtx(r)
	showResolved := r.URL.Query().Get("resolved") == "1"
	var alerts []Alert
	var deliveries []AlertDelivery
	var open, acked int
	var err error
	rowLimit := s.requestPreferences(r).TableRows
	if rowLimit <= 0 {
		rowLimit = 200
	}
	if viewer.Unrestricted() {
		alerts, err = s.store.ListAlerts(ctx, AlertFilter{IncludeResolved: showResolved, Limit: rowLimit})
		if err != nil {
			s.pageLoadError(w, r, "alerts", err)
			return
		}
		if viewer.IsAdmin() {
			deliveries, err = s.store.ListDeliveries(ctx, 50)
			if err != nil {
				s.pageLoadError(w, r, "alert deliveries", err)
				return
			}
		}
		open, acked, err = s.store.AlertCounts(ctx)
		if err != nil {
			s.pageLoadError(w, r, "alert counts", err)
			return
		}
	} else {
		allMachines, err := s.store.ListMachines(ctx)
		if err != nil {
			s.pageLoadError(w, r, "alerts machines", err)
			return
		}
		allowed := machineIDsFromSet(machineIDSet(filterMachinesForViewer(allMachines, viewer)))
		if len(allowed) > 0 {
			alerts, err = s.store.ListAlerts(ctx, AlertFilter{IncludeResolved: showResolved, MachineIDs: allowed, Limit: rowLimit})
			if err != nil {
				s.pageLoadError(w, r, "alerts", err)
				return
			}
			alerts = filterAlertsForViewer(alerts, viewer)
			for _, a := range alerts {
				if a.Status == AlertOpen {
					open++
				} else if a.Status == AlertAcknowledged {
					acked++
				}
			}
		}
	}
	page := alertPage{basePage: s.newBasePage(r, "Alert Center", "alerts", true), Deliveries: deliveries, ShowResolved: showResolved, OpenCount: open, Acknowledged: acked}
	for _, a := range alerts {
		page.Alerts = append(page.Alerts, toAlertView(a))
	}
	policies, err := s.store.ListRestoreTestPolicies(ctx)
	if err != nil {
		s.pageLoadError(w, r, "restore policies", err)
		return
	}
	editID, _ := strconv.ParseInt(r.URL.Query().Get("policy"), 10, 64)
	for _, p := range policies {
		v := restorePolicyViewFor(ctx, s.store, p)
		page.Policies = append(page.Policies, v)
		if p.ID == editID {
			copy := v
			page.EditPolicy = &copy
		}
	}
	if viewer.IsAdmin() {
		if page.PolicyMachines, err = s.store.ListMachines(ctx); err != nil {
			s.pageLoadError(w, r, "restore policy machines", err)
			return
		}
		page.PolicyBackups = policyBackupOptions(ctx, s.store, page.PolicyMachines)
		if page.EditPolicy == nil {
			def := restorePolicyViewFor(ctx, s.store, RestoreTestPolicy{
				Enabled: true, IntervalMinutes: 10080, AlertOverdue: true, SendFrequency: true,
			})
			page.EditPolicy = &def
		}
	}
	s.render(w, r, "alerts.html", page)
}

func (s *Server) handleAlertStatus(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"not_found"}})
		return
	}
	action := r.PathValue("action")
	status := map[string]string{"ack": AlertAcknowledged, "resolve": AlertResolved, "reopen": AlertOpen}[action]
	if status == "" {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"bad_request"}})
		return
	}
	if err := s.store.SetAlertStatus(ctx, id, status, time.Now().UTC()); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		http.Error(w, "could not update alert", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", fmt.Sprintf("Alert %d marked %s", id, status), time.Now().UTC())
	where := "/alerts"
	if r.PostForm.Get("resolved") == "1" {
		where += "?resolved=1"
	}
	s.redirect(w, r, where, map[string][]string{"ok": {"alert"}})
}

func (s *Server) handleRetryDelivery(w http.ResponseWriter, r *http.Request, _ Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/alerts", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.store.RetryDelivery(r.Context(), id, time.Now().UTC()); err != nil {
		http.Error(w, "could not retry delivery", http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, "/alerts", map[string][]string{"ok": {"delivery_retry"}})
}

func (s *Server) handleNotificationSettings(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	current := s.notificationSettings(ctx)
	next := current
	next.DefaultLevel = r.PostForm.Get("default_level")
	if normalizeNotifyLevel(next.DefaultLevel) == "" {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"notify_config"}})
		return
	}
	next.NtfyEnabled = r.PostForm.Get("ntfy_enabled") == "1"
	next.NtfyServer = strings.TrimSpace(r.PostForm.Get("ntfy_server"))
	next.NtfyTopic = strings.TrimSpace(r.PostForm.Get("ntfy_topic"))
	if v := r.PostForm.Get("ntfy_token"); v != "" {
		next.NtfyToken = v
	}
	next.EmailEnabled = r.PostForm.Get("email_enabled") == "1"
	next.SMTPTo = strings.TrimSpace(r.PostForm.Get("smtp_to"))
	next.TitleTemplate = cleanField(r.PostForm.Get("template_title"), 300)
	next.BodyTemplate = cleanField(r.PostForm.Get("template_body"), 5000)
	if r.PostForm.Get("templates_present") == "1" {
		if next.ChannelTitles == nil {
			next.ChannelTitles = map[string]string{}
		}
		if next.ChannelBodies == nil {
			next.ChannelBodies = map[string]string{}
		}
		for _, ch := range notificationChannels {
			next.ChannelTitles[ch] = cleanField(r.PostForm.Get("template_title_"+ch), 300)
			next.ChannelBodies[ch] = cleanField(r.PostForm.Get("template_body_"+ch), 5000)
		}
	}

	if next.NtfyEnabled {
		if _, err := validateOutboundURL(next.NtfyServer); err != nil || next.NtfyTopic == "" {
			s.redirect(w, r, "/settings", map[string][]string{"err": {"notify_config"}})
			return
		}
	}
	if next.EmailEnabled {
		if !s.cfg.SMTP.Configured() {
			s.redirect(w, r, "/settings", map[string][]string{"err": {"smtp_env"}})
			return
		}
		if _, err := parseRecipients(next.SMTPTo); err != nil {
			s.redirect(w, r, "/settings", map[string][]string{"err": {"notify_config"}})
			return
		}
	}
	if r.PostForm.Get("filters_present") == "1" {
		if next.ChannelFilters == nil {
			next.ChannelFilters = map[string]ChannelFilter{}
		}
		for _, ch := range notificationChannels {
			next.ChannelFilters[ch] = ChannelFilter{
				Machines: normalizeChannelFilterInput(r.PostForm.Get("filter_machines_" + ch)),
				Backups:  normalizeChannelFilterInput(r.PostForm.Get("filter_backups_" + ch)),
				Tags:     normalizeChannelFilterInput(r.PostForm.Get("filter_tags_" + ch)),
			}
		}
	}
	if r.PostForm.Get("events_present") == "1" {
		if next.ChannelEvents == nil {
			next.ChannelEvents = map[string]string{}
		}
		validEvents := map[string]bool{}
		for _, key := range notificationEventKeys {
			validEvents[key] = true
		}
		for _, ch := range notificationChannels {
			if r.PostForm.Get("events_"+ch+"_present") != "1" {
				continue
			}
			selected := map[string]bool{}
			for _, key := range r.PostForm["events_"+ch] {
				if validEvents[key] {
					selected[key] = true
				}
			}
			switch {
			case len(selected) == 0:
				next.ChannelEvents[ch] = "none"
			case len(selected) == len(notificationEventKeys):
				next.ChannelEvents[ch] = ""
			default:
				var keys []string
				for _, key := range notificationEventKeys {
					if selected[key] {
						keys = append(keys, key)
					}
				}
				next.ChannelEvents[ch] = strings.Join(keys, ",")
			}
		}
	}
	if err := s.saveNotificationSettings(ctx, next); err != nil {
		http.Error(w, "could not save notification settings", http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	for _, channel := range notificationChannels {
		s.setChannelPaused(ctx, channel, false, now, "Settings saved")
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Notification settings updated", now)
	s.redirect(w, r, "/settings", map[string][]string{"ok": {"notify_saved"}})
}

func (s *Server) handleNotificationTest(w http.ResponseWriter, r *http.Request, _ Session) {
	channel := r.PostForm.Get("channel")
	if !validNotificationChannel(channel) {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"notify_channel"}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.testNotification(ctx, channel); err != nil {
		s.log.Warn("notification test failed", "channel", channel, "err", err)
		s.redirect(w, r, "/settings", map[string][]string{"err": {"notify_test"}})
		return
	}
	s.redirect(w, r, "/settings", map[string][]string{"ok": {"notify_test"}})
}

func (s *Server) handleGroupNotificationRule(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	groupName := cleanField(r.PostForm.Get("group_name"), 80)
	if groupName == "" {
		s.redirect(w, r, "/settings#group-notifications", map[string][]string{"err": {"bad_request"}})
		return
	}
	level := r.PostForm.Get("notify_level")
	if level != "" && normalizeNotifyLevel(level) == "" {
		s.redirect(w, r, "/settings#group-notifications", map[string][]string{"err": {"rule"}})
		return
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.pageLoadError(w, r, "group rule machines", err)
		return
	}
	exists := false
	for _, m := range machines {
		if m.GroupName == groupName {
			exists = true
			break
		}
	}
	if !exists {
		s.redirect(w, r, "/settings#group-notifications", map[string][]string{"err": {"not_found"}})
		return
	}
	now := time.Now().UTC()
	if err := s.store.SetGroupNotifyRule(ctx, GroupNotifyRule{
		GroupName: groupName, NotifyLevel: level,
		EmailTo: cleanField(r.PostForm.Get("email_to"), 2000), NtfyTopic: cleanField(r.PostForm.Get("ntfy_topic"), 64),
	}, now); err != nil {
		s.pageLoadError(w, r, "save group rule", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", "Group notification settings saved: "+groupName, now)
	s.redirect(w, r, "/settings#group-notifications", map[string][]string{"ok": {"group_rule_saved"}})
}

func (s *Server) handleNotificationResume(w http.ResponseWriter, r *http.Request, _ Session) {
	channel := r.PathValue("channel")
	if !validNotificationChannel(channel) {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"notify_channel"}})
		return
	}
	ctx := r.Context()
	s.setChannelPaused(ctx, channel, false, time.Now().UTC(), "Resumed by administrator")
	s.redirect(w, r, "/settings", map[string][]string{"ok": {"channel_resumed"}})
}

func (s *Server) handleRotateWebhookSecret(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		s.pageLoadError(w, r, "generate webhook secret", err)
		return
	}
	secret := "whsec_" + base64.RawURLEncoding.EncodeToString(buf)
	if err := s.setSecretSetting(ctx, "notify.webhook.secret", secret); err != nil {
		s.pageLoadError(w, r, "save webhook secret", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Webhook signing secret rotated", now)
	reveal := s.putReveal(secret, "Webhook signing secret", now)
	s.redirect(w, r, "/settings", map[string][]string{"reveal_webhook": {reveal}, "ok": {"webhook_secret_rotated"}})
}

type apiAlertDTO struct {
	ID          int64      `json:"id"`
	Kind        string     `json:"kind"`
	Severity    string     `json:"severity"`
	Status      string     `json:"status"`
	MachineID   string     `json:"machineId,omitempty"`
	MachineName string     `json:"machineName,omitempty"`
	BackupID    string     `json:"backupId,omitempty"`
	BackupName  string     `json:"backupName,omitempty"`
	RunID       string     `json:"runId,omitempty"`
	Title       string     `json:"title"`
	Detail      string     `json:"detail"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   time.Time  `json:"updatedAt"`
	ResolvedAt  *time.Time `json:"resolvedAt"`
}

func (s *Server) handleAPIAlerts(w http.ResponseWriter, r *http.Request) {
	viewer := viewerFromCtx(r)
	filter := AlertFilter{IncludeResolved: r.URL.Query().Get("resolved") == "1", Limit: 300}
	var alerts []Alert
	var err error
	if viewer.Unrestricted() {
		alerts, err = s.store.ListAlerts(r.Context(), filter)
	} else {
		_, _, ids, verr := s.visibleMachines(r.Context(), viewer)
		if verr != nil {
			s.apiLoadError(w, "alerts machines", verr)
			return
		}
		if len(ids) > 0 {
			filter.MachineIDs = ids
			alerts, err = s.store.ListAlerts(r.Context(), filter)
			alerts = filterAlertsForViewer(alerts, viewer)
		}
	}
	if err != nil {
		s.apiLoadError(w, "alerts", err)
		return
	}
	out := make([]apiAlertDTO, 0, len(alerts))
	for _, a := range alerts {
		out = append(out, apiAlertDTO{a.ID, a.Kind, a.Severity, a.Status, a.MachineID, a.MachineName, a.BackupID, a.BackupName, a.RunID, a.Title, a.Detail, a.CreatedAt, a.UpdatedAt, a.ResolvedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": out})
}

func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	days := 30
	switch r.URL.Query().Get("range") {
	case "7":
		days = 7
	case "14":
		days = 14
	case "90":
		days = 90
	}
	m, err := s.scopedMetrics(r.Context(), viewerFromCtx(r), days, time.Now().UTC())
	if err != nil {
		s.apiLoadError(w, "stats", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"days": m.Days, "successRate": m.SuccessRate, "runs": m.Total, "success": m.Success,
		"warnings": m.Warning, "failed": m.Failed, "totalStorage": m.TotalStorage, "totalUploaded": m.TotalUploaded,
	})
}

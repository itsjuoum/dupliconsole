package console

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *Server) summarySettings(ctx context.Context) summarySettingsView {
	hour := 8
	if raw := s.stringSetting(ctx, "summary.hour"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 && n <= 23 {
			hour = n
		}
	}
	orgID := defaultString(s.stringSetting(ctx, "summary.organization_id"), DefaultOrganizationID)
	return summarySettingsView{
		Enabled:        s.boolSetting(ctx, "summary.enabled"),
		Hour:           hour,
		Recipients:     s.stringSetting(ctx, "summary.recipients"),
		Subject:        s.stringSetting(ctx, "summary.subject_template"),
		Body:           s.stringSetting(ctx, "summary.body_template"),
		LastSent:       s.stringSetting(ctx, "summary.last_sent_date"),
		OrganizationID: orgID,
	}
}

func (s *Server) handleSummarySettings(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.boolSetting(r.Context(), "security.confidential") {
		s.redirect(w, r, "/settings#confidential", map[string][]string{"err": {"confidential_unavailable"}})
		return
	}
	ctx := r.Context()
	enabled := r.PostForm.Get("summary_enabled") == "1"
	hour, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("summary_hour")))
	if err != nil || hour < 0 || hour > 23 {
		s.redirect(w, r, "/settings#daily-summary", map[string][]string{"err": {"summary_invalid"}})
		return
	}
	recipients := cleanField(r.PostForm.Get("summary_recipients"), 2000)
	if enabled {
		if !s.cfg.SMTP.Configured() {
			s.redirect(w, r, "/settings#daily-summary", map[string][]string{"err": {"smtp_env"}})
			return
		}
		if _, err := parseRecipients(recipients); err != nil {
			s.redirect(w, r, "/settings#daily-summary", map[string][]string{"err": {"summary_invalid"}})
			return
		}
	}
	subject := cleanField(r.PostForm.Get("summary_subject"), 200)
	body := strings.TrimSpace(r.PostForm.Get("summary_body"))
	if len(body) > 10000 {
		s.redirect(w, r, "/settings#daily-summary", map[string][]string{"err": {"summary_invalid"}})
		return
	}
	orgID := strings.TrimSpace(r.PostForm.Get("summary_organization"))
	if orgID == "" {
		orgID = DefaultOrganizationID
	}
	if _, err := s.store.GetOrganization(ctx, orgID); err != nil {
		s.redirect(w, r, "/settings#daily-summary", map[string][]string{"err": {"summary_invalid"}})
		return
	}
	now := time.Now().UTC()
	for k, v := range map[string]string{
		"summary.enabled":          boolText(enabled),
		"summary.hour":             strconv.Itoa(hour),
		"summary.recipients":       recipients,
		"summary.subject_template": subject,
		"summary.body_template":    body,
		"summary.organization_id":  orgID,
	} {
		if err := s.store.SetSetting(ctx, k, v); err != nil {
			s.pageLoadError(w, r, "save summary settings", err)
			return
		}
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", "Daily summary settings updated", now)
	s.redirect(w, r, "/settings#daily-summary", map[string][]string{"ok": {"summary_saved"}})
}

func (s *Server) handleSummarySend(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.boolSetting(r.Context(), "security.confidential") {
		s.redirect(w, r, "/settings#confidential", map[string][]string{"err": {"confidential_unavailable"}})
		return
	}
	if err := s.sendDailySummary(r.Context(), time.Now().UTC(), true); err != nil {
		s.redirect(w, r, "/settings#daily-summary", map[string][]string{"err": {"summary_failed"}})
		return
	}
	s.redirect(w, r, "/settings#daily-summary", map[string][]string{"ok": {"summary_sent"}})
}

type dailySummaryData struct {
	Date                   string
	Organization           string
	OrganizationID         string
	OrganizationCount      int
	SuborganizationRollups string
	Machines               int
	Online                 int
	Jobs                   int
	Runs24                 int
	Success24              int
	Warning24              int
	Failed24               int
	OpenAlerts             int
	Overdue                int
	RestoreFailed          int
	Source                 int64
	Storage                int64
	Uploaded               int64
	OpenProblems           string
}

func (s *Server) collectDailySummary(ctx context.Context, now time.Time) (dailySummaryData, error) {
	settings := s.summarySettings(ctx)
	orgs, err := s.store.ListOrganizations(ctx)
	if err != nil {
		return dailySummaryData{}, err
	}
	orgByID := map[string]Organization{}
	for _, o := range orgs {
		orgByID[o.ID] = o
	}
	selectedID := settings.OrganizationID
	selected, ok := orgByID[selectedID]
	if !ok {
		selectedID = DefaultOrganizationID
		selected = orgByID[DefaultOrganizationID]
	}
	subtree := organizationSubtree(orgs, selectedID)
	scopeOrgs := map[string]bool{}
	for _, id := range subtree {
		scopeOrgs[id] = true
	}
	allMachines, err := s.store.ListMachines(ctx)
	if err != nil {
		return dailySummaryData{}, err
	}
	connected := s.hub.ConnectedIDs()
	data := dailySummaryData{
		Date: now.UTC().Format("2006-01-02"), Organization: selected.Name, OrganizationID: selectedID,
		OrganizationCount: len(subtree),
	}
	var scopedMachines []Machine
	machinesByOrg := map[string][]Machine{}
	for _, m := range allMachines {
		orgID := machineOrganizationID(m)
		if !scopeOrgs[orgID] {
			continue
		}
		scopedMachines = append(scopedMachines, m)
		machinesByOrg[orgID] = append(machinesByOrg[orgID], m)
		if m.Status == StatusActive {
			data.Machines++
			if connected[m.ID] {
				data.Online++
			}
		}
	}
	since := now.Add(-24 * time.Hour)
	isRoot := selectedID == DefaultOrganizationID
	var scopedIDs []string
	for _, m := range scopedMachines {
		scopedIDs = append(scopedIDs, m.ID)
	}
	var alerts []Alert
	if isRoot {
		data.Jobs, _, data.Overdue, data.Source, data.Storage, data.Uploaded, err = s.store.FleetTotals(ctx, nil)
		if err != nil {
			return data, err
		}
		data.Runs24, data.Success24, data.Warning24, data.Failed24, err = s.store.RunCountsSince(ctx, since)
		if err != nil {
			return data, err
		}
		data.OpenAlerts, _, err = s.store.AlertCounts(ctx)
		if err != nil {
			return data, err
		}
		alerts, err = s.store.ListAlerts(ctx, AlertFilter{Limit: 100})
	} else if len(scopedIDs) > 0 {
		data.Jobs, _, data.Overdue, data.Source, data.Storage, data.Uploaded, err = s.store.FleetTotals(ctx, scopedIDs)
		if err != nil {
			return data, err
		}
		data.Runs24, data.Success24, data.Warning24, data.Failed24, err = s.store.RunCountsSinceMachines(ctx, since, scopedIDs)
		if err != nil {
			return data, err
		}
		var allScopedAlerts []Alert
		allScopedAlerts, err = s.store.ListAlerts(ctx, AlertFilter{MachineIDs: scopedIDs, Limit: 500})
		if err == nil {
			for _, a := range allScopedAlerts {
				if a.Status == AlertOpen {
					data.OpenAlerts++
				}
			}
			alerts = allScopedAlerts
			if len(alerts) > 100 {
				alerts = alerts[:100]
			}
		}
	}
	if err != nil {
		return data, err
	}
	var problems []string
	for _, a := range alerts {
		if a.Kind == "restore_test_failed" {
			data.RestoreFailed++
		}
		if len(problems) < 15 {
			name := defaultString(a.BackupName, a.BackupID)
			where := ""
			if a.MachineName != "" {
				where = " on " + a.MachineName
			}
			if name != "" {
				where += " (" + name + ")"
			}
			problems = append(problems, fmt.Sprintf("- %s%s", a.Title, where))
		}
	}
	if len(problems) == 0 {
		problems = []string{"- None"}
	}
	data.OpenProblems = strings.Join(problems, "\n")
	rollupLines := make([]string, 0, len(subtree))
	for _, orgID := range subtree {
		org := orgByID[orgID]
		if org.ID == "" {
			continue
		}
		orgMachines := machinesByOrg[orgID]
		var orgIDs []string
		active, online := 0, 0
		for _, m := range orgMachines {
			orgIDs = append(orgIDs, m.ID)
			if m.Status == StatusActive {
				active++
				if connected[m.ID] {
					online++
				}
			}
		}
		jobs, overdue, runs, succ, warn, fail, open, source, storage := 0, 0, 0, 0, 0, 0, 0, int64(0), int64(0)
		if len(orgIDs) > 0 {
			var src, stor, up int64
			if jobs, _, overdue, src, stor, up, err = s.store.FleetTotals(ctx, orgIDs); err != nil {
				return data, err
			}
			_ = up
			source, storage = src, stor
			if runs, succ, warn, fail, err = s.store.RunCountsSinceMachines(ctx, since, orgIDs); err != nil {
				return data, err
			}
			orgAlerts, aerr := s.store.ListAlerts(ctx, AlertFilter{MachineIDs: orgIDs, Limit: 500})
			if aerr != nil {
				return data, aerr
			}
			for _, a := range orgAlerts {
				if a.Status == AlertOpen {
					open++
				}
			}
		}
		rollupLines = append(rollupLines, fmt.Sprintf("- %s: %d/%d online, %d jobs, %d runs (%d success, %d warnings, %d failed), %d open alerts, %d overdue, source %s, storage %s",
			org.Name, online, active, jobs, runs, succ, warn, fail, open, overdue, bytesFmt(source), bytesFmt(storage)))
	}
	if len(rollupLines) == 0 {
		rollupLines = []string{"- None"}
	}
	data.SuborganizationRollups = strings.Join(rollupLines, "\n")
	return data, nil
}

func renderDailySummaryTemplate(tmpl string, data dailySummaryData) string {
	replacements := map[string]string{
		"{{date}}":                   data.Date,
		"{{organization}}":           data.Organization,
		"{{organizationId}}":         data.OrganizationID,
		"{{organizationCount}}":      strconv.Itoa(data.OrganizationCount),
		"{{suborganizationRollups}}": data.SuborganizationRollups,
		"{{machines}}":               strconv.Itoa(data.Machines),
		"{{online}}":                 strconv.Itoa(data.Online),
		"{{jobs}}":                   strconv.Itoa(data.Jobs),
		"{{runs24}}":                 strconv.Itoa(data.Runs24),
		"{{success24}}":              strconv.Itoa(data.Success24),
		"{{warning24}}":              strconv.Itoa(data.Warning24),
		"{{failed24}}":               strconv.Itoa(data.Failed24),
		"{{openAlerts}}":             strconv.Itoa(data.OpenAlerts),
		"{{overdue}}":                strconv.Itoa(data.Overdue),
		"{{restoreFailed}}":          strconv.Itoa(data.RestoreFailed),
		"{{source}}":                 bytesFmt(data.Source),
		"{{storage}}":                bytesFmt(data.Storage),
		"{{uploaded}}":               bytesFmt(data.Uploaded),
		"{{openProblems}}":           data.OpenProblems,
	}
	for k, v := range replacements {
		tmpl = strings.ReplaceAll(tmpl, k, v)
	}
	return tmpl
}

const defaultSummarySubject = "DupliConsole daily summary — {{date}}"
const defaultSummaryBody = `DupliConsole daily summary for {{date}}
Organization scope: {{organization}} ({{organizationCount}} organizations including sub-organizations)

Machines: {{online}} of {{machines}} online
Backup jobs: {{jobs}}
Last 24 hours: {{runs24}} runs — {{success24}} success, {{warning24}} warnings, {{failed24}} failed
Open alerts: {{openAlerts}} · overdue: {{overdue}} · restore test failures: {{restoreFailed}}
Latest source size: {{source}} · destination storage: {{storage}} · uploaded: {{uploaded}}

Sub-organization rollups:
{{suborganizationRollups}}

Open problems:
{{openProblems}}`

func (s *Server) buildDailySummaryMessage(ctx context.Context, now time.Time) (subject, body, recipients string, err error) {
	data, err := s.collectDailySummary(ctx, now)
	if err != nil {
		return "", "", "", err
	}
	settings := s.summarySettings(ctx)
	recipients = strings.TrimSpace(settings.Recipients)
	if recipients == "" {
		recipients, _, _ = s.store.GetSetting(ctx, "notify.email.to")
	}
	if strings.TrimSpace(recipients) == "" {
		return "", "", "", errors.New("no summary recipients configured")
	}
	if _, err := parseRecipients(recipients); err != nil {
		return "", "", "", err
	}
	subjectT := settings.Subject
	if subjectT == "" {
		subjectT = defaultSummarySubject
	}
	bodyT := settings.Body
	if bodyT == "" {
		bodyT = defaultSummaryBody
	}
	return renderDailySummaryTemplate(subjectT, data), renderDailySummaryTemplate(bodyT, data), recipients, nil
}

func (s *Server) sendDailySummary(ctx context.Context, now time.Time, manual bool) error {
	settings := s.summarySettings(ctx)
	day := now.UTC().Format("2006-01-02")
	if !manual {
		if !settings.Enabled {
			return nil
		}
		if now.UTC().Hour() < settings.Hour {
			return nil
		}
		if last := s.stringSetting(ctx, "summary.last_attempt_date"); last == day {
			return nil
		}
	}
	subject, body, recipients, err := s.buildDailySummaryMessage(ctx, now)
	if err != nil {
		return err
	}
	n := s.notificationSettings(ctx)
	if !s.cfg.SMTP.Configured() {
		return errors.New("SMTP transport is not configured")
	}
	n.SMTPTo = recipients
	sendErr := s.sendEmail(ctx, n, notificationPayload{
		Event: "summary", Severity: "info", Title: subject, Detail: body, Timestamp: now.UTC(),
	})
	if sendErr != nil {
		_ = s.store.AddEvent(ctx, "warning", "alert", "", "Daily summary email failed: "+sendErr.Error(), now.UTC())
		return sendErr
	}
	_ = s.store.SetSetting(ctx, "summary.last_attempt_date", day)
	_ = s.store.SetSetting(ctx, "summary.last_sent_date", day)
	_ = s.store.AddEvent(ctx, "info", "alert", "", "Daily summary emailed to "+recipients, now.UTC())
	return nil
}

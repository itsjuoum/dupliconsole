package console

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

func toCaseView(c AlertCase) caseView {
	v := caseView{AlertCase: c, ProblemLabel: caseProblemLabel(c.Problem), SeverityClass: "warning"}
	switch c.Problem {
	case "backup_failed", "restore_test_failed", "restore_test_overdue":
		v.SeverityClass = "failed"
	}
	switch {
	case c.Status == CaseResolved:
		v.StatusLabel, v.StatusClass = "Resolved", "success"
	case c.AcknowledgedAt != nil:
		v.StatusLabel, v.StatusClass = "Acknowledged", "info"
	default:
		v.StatusLabel, v.StatusClass = "Open", "warning"
	}
	return v
}

func toCaseEventView(e AlertCaseEvent) caseEventView {
	v := caseEventView{AlertCaseEvent: e, KindLabel: categoryTitle(e.Kind), KindClass: "info", SourceLabel: categoryTitle(e.Source)}
	switch e.Kind {
	case caseOpened, caseReopened:
		v.KindLabel, v.KindClass = "Opened", "warning"
		if e.Kind == caseReopened {
			v.KindLabel, v.KindClass = "Reopened", "warning"
		}
	case caseRepeated:
		v.KindLabel, v.KindClass = "Reported again", "warning"
	case caseAcknowledged:
		v.KindLabel, v.KindClass = "Acknowledged", "info"
	case caseResolvedKind:
		v.KindLabel, v.KindClass = "Resolved", "success"
	}
	return v
}

func (s *Server) handleCases(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	viewer := viewerFromCtx(r)
	enabled := s.store.CasesEnabled(ctx)
	filter := r.URL.Query().Get("status")
	if filter != CaseResolved && filter != "all" {
		filter = CaseOpen
	}
	page := casesPage{basePage: s.newBasePage(r, "Alert Cases", "alerts", false), Filter: filter, Enabled: enabled}
	var machineIDs []string
	if viewer.Restricted() {
		machines, err := s.store.ListMachines(ctx)
		if err != nil {
			s.pageLoadError(w, r, "cases machines", err)
			return
		}
		allowed := filterMachinesForViewer(machines, viewer)
		if len(allowed) == 0 {
			s.render(w, r, "cases.html", page)
			return
		}
		machineIDs = machineIDsFromSet(machineIDSet(allowed))
	}
	rowLimit := s.requestPreferences(r).TableRows
	if rowLimit <= 0 {
		rowLimit = 200
	}
	all, err := s.store.ListCases(ctx, CaseFilter{MachineIDs: machineIDs, Limit: rowLimit})
	if err != nil {
		s.pageLoadError(w, r, "cases", err)
		return
	}
	all = filterCasesForViewer(all, viewer)
	for _, c := range all {
		if c.Status == CaseResolved {
			page.ResolvedCount++
		} else {
			page.OpenCount++
		}
		if filter == CaseOpen && c.Status == CaseResolved {
			continue
		}
		if filter == CaseResolved && c.Status != CaseResolved {
			continue
		}
		page.Cases = append(page.Cases, toCaseView(c))
	}
	s.render(w, r, "cases.html", page)
}

func (s *Server) handleCaseEnable(w http.ResponseWriter, r *http.Request, _ Session) {
	if err := s.store.SetCasesEnabled(r.Context(), true); err != nil {
		s.pageLoadError(w, r, "enable cases", err)
		return
	}
	_ = s.store.AddEvent(r.Context(), "info", "alert", "", "Alert cases turned on", time.Now().UTC())
	s.redirect(w, r, "/cases", map[string][]string{"ok": {"cases_enabled"}})
}

func (s *Server) handleCaseDisable(w http.ResponseWriter, r *http.Request, _ Session) {
	if err := s.store.SetCasesEnabled(r.Context(), false); err != nil {
		s.pageLoadError(w, r, "disable cases", err)
		return
	}
	_ = s.store.AddEvent(r.Context(), "info", "alert", "", "Alert cases turned off", time.Now().UTC())
	s.redirect(w, r, "/cases", map[string][]string{"ok": {"cases_disabled"}})
}

func (s *Server) handleCaseDetail(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.renderMessage(w, r, http.StatusNotFound, "Case not found", "Case not found", "That alert case does not exist.")
		return
	}
	c, err := s.store.GetCase(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.renderMessage(w, r, http.StatusNotFound, "Case not found", "Case not found", "That alert case does not exist.")
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "case", err)
		return
	}
	if !viewerFromCtx(r).AllowsBackupID(c.MachineID, c.BackupID) {
		s.renderMessage(w, r, http.StatusNotFound, "Case not found", "Case not found", "That alert case is not available to this account.")
		return
	}
	events, err := s.store.ListCaseEvents(ctx, id, 300)
	if err != nil {
		s.pageLoadError(w, r, "case events", err)
		return
	}
	page := casePage{basePage: s.newBasePage(r, "Case #"+strconv.FormatInt(c.ID, 10), "alerts", false), Case: toCaseView(c)}
	for _, e := range events {
		page.Events = append(page.Events, toCaseEventView(e))
	}
	if alerts, err := s.store.ListAlerts(ctx, AlertFilter{MachineID: c.MachineID, IncludeResolved: true, Limit: 200}); err == nil {
		for _, a := range alerts {
			if a.BackupID == c.BackupID && caseProblemForAlertKind(a.Kind) == c.Problem {
				page.Alerts = append(page.Alerts, toAlertView(a))
			}
		}
	}
	s.render(w, r, "case.html", page)
}

func (s *Server) handleCaseResolve(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/cases", map[string][]string{"err": {"not_found"}})
		return
	}
	now := time.Now().UTC()
	detail := "Resolved by " + sess.Username
	if note := cleanField(r.PostForm.Get("note"), 1000); note != "" {
		detail += ": " + note
	}
	if err := s.store.ResolveCaseByID(ctx, id, "Closed by hand", "manual", detail, now); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/cases", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		s.pageLoadError(w, r, "resolve case", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", fmt.Sprintf("Alert case #%d resolved by %s", id, sess.Username), now)
	s.broker.Publish()
	s.redirect(w, r, "/cases/"+strconv.FormatInt(id, 10), map[string][]string{"ok": {"case_resolved"}})
}

func (s *Server) handleCaseAck(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/cases", map[string][]string{"err": {"not_found"}})
		return
	}
	now := time.Now().UTC()
	ref := cleanField(r.PostForm.Get("reference"), 120)
	if err := s.store.AcknowledgeCase(ctx, id, sess.Username, ref, now); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/cases", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		s.pageLoadError(w, r, "acknowledge case", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", fmt.Sprintf("Alert case #%d acknowledged by %s", id, sess.Username), now)
	s.broker.Publish()
	s.redirect(w, r, "/cases/"+strconv.FormatInt(id, 10), map[string][]string{"ok": {"case_acked"}})
}

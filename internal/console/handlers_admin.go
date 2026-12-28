package console

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// --- session helpers ---

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user User) (Session, error) {
	now := time.Now().UTC()
	token := newSessionToken()
	csrf := newCSRFToken()
	expires := now.Add(sessionLifetime)
	sess := Session{IDHash: sha256Hex(token), UserID: user.ID, Username: user.Username, Role: user.Role, CSRF: csrf, ExpiresAt: expires}
	if err := s.store.CreateSession(r.Context(), sess.IDHash, user.ID, csrf, now, expires); err != nil {
		return Session{}, err
	}
	s.setSessionCookie(w, r, token, expires)
	return sess, nil
}

func (s *Server) newAuthBase(r *http.Request, title string) basePage {
	var notice, errMsg string
	if code := r.URL.Query().Get("ok"); code != "" {
		notice = noticeText[code]
	}
	lang := negotiateLanguage(r)
	p := basePage{Title: translatePageTitle(lang, title), Base: s.cfg.ExternalBase(r), AuthPage: true, Notice: notice, Error: errMsg, Year: time.Now().UTC().Year(), Theme: "system", Density: "comfortable", Language: lang, Landing: "dashboard"}
	return p
}

func (s *Server) renderMessage(w http.ResponseWriter, r *http.Request, status int, title, heading, msg string) {
	p := s.newBasePage(r, title, "", false)
	s.renderStatus(w, r, status, "message.html", messagePage{basePage: p, Heading: heading, Message: msg})
}

// --- first run / login / logout ---

func (s *Server) handleSetupGet(w http.ResponseWriter, r *http.Request) {
	hasAdmin, _ := s.store.HasAdmin(r.Context())
	if hasAdmin {
		http.Redirect(w, r, s.cfg.PublicURL(r, "/login"), http.StatusSeeOther)
		return
	}
	p := s.newAuthBase(r, "Set up DupliConsole")
	page := setupPage{basePage: p, Token: r.URL.Query().Get("token")}
	s.render(w, r, "setup.html", page)
}

func (s *Server) handleSetupPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	hasAdmin, _ := s.store.HasAdmin(r.Context())
	if hasAdmin {
		http.Redirect(w, r, s.cfg.PublicURL(r, "/login"), http.StatusSeeOther)
		return
	}
	now := time.Now().UTC()
	key := clientLimitKey(r, s.cfg)
	if !s.limiter.allowed(key, now) {
		page := setupPage{basePage: s.newAuthBase(r, "Set up DupliConsole")}
		page.Error = "Too many attempts. Wait a few minutes before trying again."
		s.renderStatus(w, r, http.StatusTooManyRequests, "setup.html", page)
		return
	}
	token := r.PostForm.Get("token")
	stored, ok, _ := s.store.GetSetting(r.Context(), "setup_token_hash")
	if !ok || subtle.ConstantTimeCompare([]byte(sha256Hex(token)), []byte(stored)) != 1 {
		s.limiter.fail(key, now)
		page := setupPage{basePage: s.newAuthBase(r, "Set up DupliConsole"), Token: token}
		page.Error = "The setup token is not correct. Use the token printed in the container log when DupliConsole first started."
		s.renderStatus(w, r, http.StatusForbidden, "setup.html", page)
		return
	}
	password, confirm := r.PostForm.Get("password"), r.PostForm.Get("confirm")
	if len(password) < 10 {
		page := setupPage{basePage: s.newAuthBase(r, "Set up DupliConsole"), Token: token}
		page.Error = "Choose a password of at least 10 characters."
		s.renderStatus(w, r, http.StatusBadRequest, "setup.html", page)
		return
	}
	if password != confirm {
		page := setupPage{basePage: s.newAuthBase(r, "Set up DupliConsole"), Token: token}
		page.Error = "The passwords do not match."
		s.renderStatus(w, r, http.StatusBadRequest, "setup.html", page)
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		page := setupPage{basePage: s.newAuthBase(r, "Set up DupliConsole"), Token: token}
		page.Error = err.Error()
		s.renderStatus(w, r, http.StatusBadRequest, "setup.html", page)
		return
	}

	s.setupMu.Lock()
	err = s.store.CreateAdmin(r.Context(), hash, now)
	if err == nil {
		s.setupToken = ""
	}
	s.setupMu.Unlock()
	if errors.Is(err, ErrAlreadySetup) {
		http.Redirect(w, r, s.cfg.PublicURL(r, "/login"), http.StatusSeeOther)
		return
	}
	if err != nil {
		http.Error(w, "could not create administrator", http.StatusInternalServerError)
		return
	}
	s.limiter.reset(key)
	_ = s.store.AddEvent(r.Context(), "info", "security", "", "Administrator account created", now)
	admin, err := s.store.GetUserByUsername(r.Context(), "admin")
	if err != nil {
		http.Error(w, "could not load administrator", http.StatusInternalServerError)
		return
	}
	if _, err := s.startSession(w, r, admin); err != nil {
		http.Error(w, "could not start session", http.StatusInternalServerError)
		return
	}
	s.broker.Publish()
	http.Redirect(w, r, s.cfg.PublicURL(r, "/"), http.StatusSeeOther)
}

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	hasAdmin, _ := s.store.HasAdmin(r.Context())
	if !hasAdmin {
		http.Redirect(w, r, s.cfg.PublicURL(r, "/setup"), http.StatusSeeOther)
		return
	}
	nextRaw := strings.TrimSpace(r.URL.Query().Get("next"))
	next := safeNext(nextRaw)
	if _, ok := s.sessionFromRequest(r); ok {
		if nextRaw == "" {
			if sess, ok := s.sessionFromRequest(r); ok {
				if prefs, err := s.store.GetUserPreferences(r.Context(), sess.UserID); err == nil {
					next = landingPath(prefs.Landing)
				}
			}
		}
		http.Redirect(w, r, s.cfg.PublicURL(r, next), http.StatusSeeOther)
		return
	}
	page := loginPage{basePage: s.newAuthBase(r, "Sign in"), Next: next}
	if code := strings.TrimSpace(r.URL.Query().Get("err")); code != "" {
		page.Error = defaultString(errorText[code], "Sign-in failed.")
	}
	s.loginPageSSO(r.Context(), &page)
	s.render(w, r, "login.html", page)
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	hasAdmin, _ := s.store.HasAdmin(r.Context())
	if !hasAdmin {
		http.Redirect(w, r, s.cfg.PublicURL(r, "/setup"), http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	key := clientLimitKey(r, s.cfg)
	nextRaw := strings.TrimSpace(r.PostForm.Get("next"))
	next := safeNext(nextRaw)
	username := strings.TrimSpace(r.PostForm.Get("username"))
	if username == "" {
		username = "admin"
	}
	page := loginPage{basePage: s.newAuthBase(r, "Sign in"), Next: next, Username: username}
	if code := strings.TrimSpace(r.URL.Query().Get("err")); code != "" {
		page.Error = defaultString(errorText[code], "Sign-in failed.")
	}
	s.loginPageSSO(r.Context(), &page)
	if !s.limiter.allowed(key, now) {
		page.Error = "Too many sign-in attempts. Wait a few minutes before trying again."
		s.renderStatus(w, r, http.StatusTooManyRequests, "login.html", page)
		return
	}
	user, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil || !user.Active() || !verifyPassword(user.PasswordHash, r.PostForm.Get("password")) {
		s.limiter.fail(key, now)
		page.Error = "That username or password is not correct."
		s.renderStatus(w, r, http.StatusUnauthorized, "login.html", page)
		return
	}
	if nextRaw == "" {
		if prefs, err := s.store.GetUserPreferences(r.Context(), user.ID); err == nil {
			next = landingPath(prefs.Landing)
		}
	}
	pending, err := s.beginLoginOrTwoFactor(w, r, user, next, " signed in", now)
	if err != nil {
		http.Error(w, "could not start sign-in", http.StatusInternalServerError)
		return
	}
	if pending {
		return
	}
	s.limiter.reset(key)
	s.finishLogin(w, r, user, next, " signed in", now)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess Session) {
	_ = s.store.DeleteSession(r.Context(), sess.IDHash)
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, s.cfg.PublicURL(r, "/login")+"?ok=signed_out", http.StatusSeeOther)
}

// --- dashboard ---

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	base := s.cfg.ExternalBase(r)
	viewer := viewerFromCtx(r)
	allMachines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.pageLoadError(w, r, "dashboard machines", err)
		return
	}
	machines := filterMachinesForViewer(allMachines, viewer)
	allowedIDs := machineIDsFromSet(machineIDSet(machines))
	connected := s.hub.ConnectedIDs()
	var pending []Enrollment
	if viewer.IsAdmin() && viewer.InRootOrganization() {
		pending, err = s.store.PendingEnrollments(ctx, now)
		if err != nil {
			s.pageLoadError(w, r, "dashboard pending enrollments", err)
			return
		}
	}
	var summary RunSummary
	if viewer.Unrestricted() {
		summary, err = s.store.RunSummary(ctx, now)
		if err != nil {
			s.pageLoadError(w, r, "dashboard run summary", err)
			return
		}
	} else if len(allowedIDs) > 0 {
		summary, err = s.scopedRunSummary(ctx, viewer, now, allowedIDs)
		if err != nil {
			s.pageLoadError(w, r, "dashboard run summary", err)
			return
		}
	}
	runFilter := RunFilter{Limit: 200}
	recentFilter := RunFilter{Limit: 9}
	eventFilter := EventFilter{Limit: 8}
	if viewer.Restricted() {
		runFilter.MachineIDs, recentFilter.MachineIDs, eventFilter.MachineIDs = allowedIDs, allowedIDs, allowedIDs
	}
	var runningRuns, recentRuns []Run
	var events []Event
	if viewer.Unrestricted() || len(allowedIDs) > 0 {
		runningRuns, err = s.store.ListRuns(ctx, RunFilter{MachineIDs: runFilter.MachineIDs, Status: RunRunning, Limit: 200})
		if err != nil {
			s.pageLoadError(w, r, "dashboard running runs", err)
			return
		}
		runningRuns = filterRunsForViewer(runningRuns, viewer)
		recentRuns, err = s.store.ListRuns(ctx, RunFilter{MachineIDs: recentFilter.MachineIDs, Limit: 9})
		if err != nil {
			s.pageLoadError(w, r, "dashboard recent runs", err)
			return
		}
		recentRuns = filterRunsForViewer(recentRuns, viewer)
		events, err = s.store.ListEvents(ctx, eventFilter)
		if err != nil {
			s.pageLoadError(w, r, "dashboard events", err)
			return
		}
		events = filterEventsForViewer(events, viewer)
	}
	rangeDays := 30
	switch r.URL.Query().Get("range") {
	case "7":
		rangeDays = 7
	case "14":
		rangeDays = 14
	case "90":
		rangeDays = 90
	}
	metrics, err := s.scopedMetrics(ctx, viewer, rangeDays, now)
	if err != nil {
		s.pageLoadError(w, r, "dashboard metrics", err)
		return
	}
	names := machineNameMap(machines)

	page := dashboardPage{basePage: s.newBasePage(r, "Overview", "dashboard", true), Metrics: metrics, RangeDays: rangeDays, ChartURL: base + "/"}
	if viewer.Unrestricted() || len(allowedIDs) > 0 {
		page.TotalJobs, page.TotalRuns, page.TotalOverdue, page.TotalSource, page.TotalStorage, page.TotalUploaded, _ = s.viewerFleetTotals(ctx, viewer, allowedIDs)
	}
	activeViews := make([]machineView, 0)
	for _, m := range machines {
		if m.Status == StatusActive {
			activeViews = append(activeViews, toMachineView(m, connected[m.ID], base))
		}
	}
	sortMachineViews(activeViews)
	if len(activeViews) > 5 {
		activeViews = activeViews[:5]
	}
	page.Machines = activeViews
	for _, e := range pending {
		page.Pending = append(page.Pending, toEnrollmentView(e))
	}
	page.Runs24h, page.Success24h, page.Failed24h = summary.Last24h, summary.Success24h, summary.Failed24h
	for i := range runningRuns {
		page.Running = append(page.Running, toRunView(runningRuns[i], base))
	}
	for i := range recentRuns {
		page.Recent = append(page.Recent, toRunView(recentRuns[i], base))
	}
	prefs := s.requestPreferences(r)
	page.RecentTable = runTableView{Runs: page.Recent, HiddenColumns: hiddenColumnList(prefs.JobHiddenColumns, jobOptionalColumns), Language: prefs.Language}
	page.Sections = dashboardSections(prefs.DashboardOrder)
	for _, e := range events {
		page.Events = append(page.Events, toEventView(e, names, base))
	}
	s.render(w, r, "dashboard.html", page)
}

func sortMachineViews(views []machineView) {
	sort.SliceStable(views, func(i, j int) bool {
		if views[i].Connected != views[j].Connected {
			return views[i].Connected
		}
		ti, tj := views[i].LastSeenAt, views[j].LastSeenAt
		if ti == nil {
			return false
		}
		if tj == nil {
			return true
		}
		return ti.After(*tj)
	})
}

// --- machines and enrollment approval ---

func (s *Server) handleMachines(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	base := s.cfg.ExternalBase(r)
	viewer := viewerFromCtx(r)
	allMachines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.pageLoadError(w, r, "machines", err)
		return
	}
	machines := filterMachinesForViewer(allMachines, viewer)
	connected := s.hub.ConnectedIDs()
	var pending []Enrollment
	if viewer.IsAdmin() && viewer.InRootOrganization() {
		pending, err = s.store.PendingEnrollments(ctx, time.Now().UTC())
		if err != nil {
			s.pageLoadError(w, r, "pending enrollments", err)
			return
		}
	}
	connectorURL := map[string]string{}
	if viewer.IsAdmin() {
		connectors, err := s.store.ListConnectors(ctx)
		if err != nil {
			s.pageLoadError(w, r, "machines connectors", err)
			return
		}
		for _, c := range connectors {
			connectorURL[c.MachineID] = c.URL
		}
	}
	page := machinesPage{basePage: s.newBasePage(r, "Machines", "machines", true)}
	machinePrefs := s.requestPreferences(r)
	page.HiddenMachineColumns = hiddenColumnList(machinePrefs.MachineHiddenColumns, machineOptionalColumns)
	page.HiddenMachineColumnsMap = map[string]bool{}
	for _, col := range page.HiddenMachineColumns {
		page.HiddenMachineColumnsMap[col] = true
	}
	page.ExportCSV = base + "/export/machines.csv"
	page.ExportJSON = base + "/export/machines.json"
	page.View = "table"
	if r.URL.Query().Get("view") == "cards" {
		page.View = "cards"
	}
	machineQuery := r.URL.Query()
	machineQuery.Del("view")
	machineQuery.Del("partial")
	machineQuery.Del("ok")
	machineQuery.Del("err")
	cardsQuery := cloneValues(machineQuery)
	cardsQuery.Set("view", "cards")
	tableQuery := cloneValues(machineQuery)
	tableQuery.Set("view", "table")
	page.CardsURL = base + "/machines"
	if enc := cardsQuery.Encode(); enc != "" {
		page.CardsURL += "?" + enc
	}
	page.TableURL = base + "/machines"
	if enc := tableQuery.Encode(); enc != "" {
		page.TableURL += "?" + enc
	}
	page.TagFilterMap = map[string]bool{}
	seenFilterTag := map[string]bool{}
	for _, raw := range r.URL.Query()["tag"] {
		for _, part := range strings.Split(raw, ",") {
			if tag := normalizeTag(part); tag != "" && !seenFilterTag[tag] {
				seenFilterTag[tag] = true
				page.TagFilters = append(page.TagFilters, tag)
				page.TagFilterMap[tag] = true
			}
		}
	}
	page.GroupFilter = cleanField(r.URL.Query().Get("group"), 80)
	page.Search = strings.TrimSpace(r.URL.Query().Get("search"))
	page.StatusFilterMap = map[string]bool{}
	for _, raw := range r.URL.Query()["status"] {
		for _, part := range strings.Split(raw, ",") {
			if st := strings.TrimSpace(part); validRunStatus(st) && !page.StatusFilterMap[st] {
				page.StatusFilterMap[st] = true
				page.StatusFilters = append(page.StatusFilters, st)
			}
		}
	}
	page.Sort = r.URL.Query().Get("sort")
	switch page.Sort {
	case "name", "last_backup", "source", "destination":
	default:
		page.Sort = "last_online"
	}
	search := strings.ToLower(page.Search)
	seenTags := map[string]bool{}
	seenGroups := map[string]bool{}
	for _, m := range machines {
		for _, t := range m.Tags {
			if !seenTags[t] {
				seenTags[t] = true
				page.AllTags = append(page.AllTags, t)
			}
		}
		if g := strings.TrimSpace(m.GroupName); g != "" && !seenGroups[g] {
			seenGroups[g] = true
			page.AllGroups = append(page.AllGroups, g)
		}
	}
	sort.Strings(page.AllTags)
	sort.Strings(page.AllGroups)
	matchesSearch := func(parts ...string) bool {
		if search == "" {
			return true
		}
		for _, p := range parts {
			if strings.Contains(strings.ToLower(p), search) {
				return true
			}
		}
		return false
	}
	matchesTag := func(m Machine) bool {
		if len(page.TagFilters) == 0 {
			return true
		}
		for _, t := range m.Tags {
			if page.TagFilterMap[t] {
				return true
			}
		}
		return false
	}
	if len(page.TagFilters) == 0 {
		for _, e := range pending {
			if !matchesSearch(e.MachineName, e.MachineID, e.ID) {
				continue
			}
			page.Pending = append(page.Pending, toEnrollmentView(e))
		}
	}
	for _, m := range machines {
		if !matchesTag(m) || !matchesSearch(m.DisplayName(), m.MachineName, m.ID, m.ReportedMachineID, m.GroupName) {
			continue
		}
		if page.GroupFilter != "" && m.GroupName != page.GroupFilter {
			continue
		}
		if m.Status == StatusActive {
			runs, err := s.store.LatestRunsByMachine(ctx, m.ID)
			if err != nil {
				s.pageLoadError(w, r, "machine latest runs", err)
				return
			}
			runs = filterRunsForViewer(runs, viewer)
			row := toMachineRowView(m, connected[m.ID], runs, base, connectorURL[m.ID])
			row.RestoreLabel, row.RestoreClass, row.RestoreOverdue, row.RestoreLastAt = restoreTestMachineSummary(ctx, s, m, time.Now().UTC(), viewer)
			page.Active = append(page.Active, row)
		} else {
			page.Revoked = append(page.Revoked, toMachineView(m, connected[m.ID], base))
		}
	}
	if len(page.StatusFilters) > 0 {
		filtered := page.Active[:0]
		for _, row := range page.Active {
			match := false
			for _, b := range row.BackupStates {
				if page.StatusFilterMap[b.Class] {
					match = true
					break
				}
			}
			if match {
				filtered = append(filtered, row)
			}
		}
		page.Active = filtered
	}
	sort.SliceStable(page.Active, func(i, j int) bool {
		a, b := page.Active[i], page.Active[j]
		switch page.Sort {
		case "name":
			return strings.ToLower(a.DisplayName) < strings.ToLower(b.DisplayName)
		case "last_backup":
			if a.LastBackupAt == nil {
				return false
			}
			if b.LastBackupAt == nil {
				return true
			}
			return a.LastBackupAt.After(*b.LastBackupAt)
		case "source":
			return a.SourceBytes > b.SourceBytes
		case "destination":
			return a.DestinationBytes > b.DestinationBytes
		default:
			if a.Connected != b.Connected {
				return a.Connected
			}
			ti, tj := a.LastSeenAt, b.LastSeenAt
			if ti == nil {
				return false
			}
			if tj == nil {
				return true
			}
			return ti.After(*tj)
		}
	})
	rowLimit := s.requestPreferences(r).TableRows
	if rowLimit > 0 {
		if len(page.Active) > rowLimit {
			page.Active = page.Active[:rowLimit]
		}
		if len(page.Revoked) > rowLimit {
			page.Revoked = page.Revoked[:rowLimit]
		}
	}
	s.render(w, r, "machines.html", page)
}

func (s *Server) handleMachine(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	base := s.cfg.ExternalBase(r)
	m, err := s.store.GetMachine(ctx, r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		s.renderMessage(w, r, http.StatusNotFound, "Machine not found", "Machine not found", "It may have been removed, or the link is incorrect.")
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "machine", err)
		return
	}
	if !viewerFromCtx(r).Allows(m) {
		s.renderMessage(w, r, http.StatusNotFound, "Machine not found", "Machine not found", "It may have been removed, or the link is incorrect.")
		return
	}
	page := machinePage{basePage: s.newBasePage(r, m.DisplayName(), "machines", true)}
	if org, err := s.store.GetOrganization(ctx, machineOrganizationID(m)); err == nil {
		page.OrganizationName = org.Name
	} else {
		page.OrganizationName = machineOrganizationID(m)
	}
	page.Machine = toMachineView(m, s.hub.IsConnected(m.ID), base)
	rangeDays := 30
	switch r.URL.Query().Get("range") {
	case "7":
		rangeDays = 7
	case "14":
		rangeDays = 14
	case "90":
		rangeDays = 90
	}
	viewer := viewerFromCtx(r)
	metrics, err := s.machineMetrics(ctx, m.ID, rangeDays, time.Now().UTC(), viewer)
	if err != nil {
		s.pageLoadError(w, r, "machine metrics", err)
		return
	}
	page.Metrics, page.RangeDays, page.ChartURL = metrics, rangeDays, base+"/machines/"+m.ID
	runs, err := s.store.ListRuns(ctx, RunFilter{MachineID: m.ID, Limit: 25})
	if err != nil {
		s.pageLoadError(w, r, "machine runs", err)
		return
	}
	runs = filterRunsForViewer(runs, viewer)
	for i := range runs {
		page.Runs = append(page.Runs, toRunView(runs[i], base))
	}
	machinePrefs := s.requestPreferences(r)
	page.RunsTable = runTableView{Runs: page.Runs, HiddenColumns: hiddenColumnList(machinePrefs.JobHiddenColumns, jobOptionalColumns), Language: machinePrefs.Language}
	machineRule, err := s.store.GetMachineNotifyRule(ctx, m.ID)
	if err != nil {
		s.pageLoadError(w, r, "machine notification rule", err)
		return
	}
	page.MachineRule = machineRule
	if len(runs) > 0 {
		rule, err := s.store.GetJobRule(ctx, m.ID, runs[0].BackupID)
		if err != nil {
			s.pageLoadError(w, r, "machine job rule", err)
			return
		}
		rule.NotifyMode = normalizeNotifyLevel(rule.NotifyMode)
		page.Rule = rule
		page.RuleBackupID = runs[0].BackupID
		page.RuleBackupName = defaultString(runs[0].BackupName, runs[0].BackupID)
		page.RuleSet = true
	}
	events, err := s.store.ListEvents(ctx, EventFilter{MachineID: m.ID, Limit: 25})
	if err != nil {
		s.pageLoadError(w, r, "machine events", err)
		return
	}
	events = filterEventsForViewer(events, viewer)
	if jobs, err := s.store.ListJobs(ctx, m.ID); err == nil {
		page.AllJobs = filterJobsForViewer(jobs, m.ID, viewer)
	}
	if conn, err := s.store.GetConnector(ctx, m.ID); err == nil {
		v := toConnectorView(conn, m.DisplayName())
		page.Connector = &v
		page.RemoteEnabled = s.cfg.EnableRemoteActions
		page.RemoteTask = s.remoteTask(ctx, m.ID)
		if jobs, err := s.store.ListJobs(ctx, m.ID); err == nil {
			page.Jobs = filterJobsForViewer(jobs, m.ID, viewer)
		}
	}
	names := map[string]string{m.ID: m.DisplayName()}
	for _, e := range events {
		page.Events = append(page.Events, toEventView(e, names, base))
	}
	if viewerFromCtx(r).IsAdmin() {
		if !s.boolSetting(ctx, "security.confidential") {
			page.Variables, page.Configs, page.ConfigWarnings = s.machineConfigPageData(ctx, m)
		}
		if all, err := s.store.ListMachines(ctx); err == nil {
			for _, other := range all {
				if other.ID != m.ID {
					page.MergeMachines = append(page.MergeMachines, other)
				}
			}
		}
	}
	page.RestoreTests, _, _ = s.restoreTestsForMachine(ctx, m, time.Now().UTC())
	if viewer.Restricted() {
		visibleTests := page.RestoreTests[:0]
		for _, rt := range page.RestoreTests {
			if viewer.AllowsBackupID(m.ID, rt.BackupID) {
				visibleTests = append(visibleTests, rt)
			}
		}
		page.RestoreTests = visibleTests
	}
	s.render(w, r, "machine.html", page)
}

func (s *Server) handleMachineRevoke(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	m, err := s.store.GetMachine(ctx, id)
	if err != nil {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	now := time.Now().UTC()
	if m.Status == StatusActive {
		if err := s.store.RevokeMachine(ctx, id, "Revoked by administrator"); err != nil {
			http.Error(w, "could not revoke machine", http.StatusInternalServerError)
			return
		}
		s.hub.Drop(id, "revoked by administrator")
		_ = s.store.AddEvent(ctx, "warning", "security", id, fmt.Sprintf("Machine revoked: %s", m.MachineName), now)
		s.broker.Publish()
	}
	s.redirect(w, r, "/machines", map[string][]string{"ok": {"revoked"}})
}

func (s *Server) handleMachineEnableReporting(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	m, err := s.store.GetMachine(ctx, id)
	if err != nil || m.Status != StatusActive {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.hub.EnableReporting(ctx, id); err != nil {
		http.Error(w, "could not enable reporting", http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, "/machines/"+id, map[string][]string{"ok": {"reporting"}})
}

func (s *Server) handleClaimGet(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	page := claimPage{basePage: s.newBasePage(r, "Claim machine", "machines", false)}
	e, err := s.store.EnrollmentByClaimHash(ctx, sha256Hex(r.PathValue("secret")))
	if errors.Is(err, ErrNotFound) {
		page.Missing = true
		s.renderStatus(w, r, http.StatusNotFound, "claim.html", page)
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "claim enrollment", err)
		return
	}
	status := e.Status
	if status == enrollPending && !e.ExpiresAt.After(now) {
		status = "expired"
		_ = s.store.Prune(ctx, now, 0)
	}
	ev := toEnrollmentView(e)
	page.Enrollment = &ev
	page.Status = status
	page.CanAct = status == enrollPending
	s.render(w, r, "claim.html", page)
}

func (s *Server) handleEnrollmentApprove(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	id := r.PathValue("id")
	e, err := s.store.EnrollmentByID(ctx, id)
	if err != nil {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	newMachineID := machineIDForEnrollment(id)
	m, err := s.store.ApproveEnrollment(ctx, id, newMachineID, newRandomID(16), now)
	if err != nil {
		code := "bad_request"
		switch {
		case errors.Is(err, ErrNotFound):
			code = "not_found"
		case errors.Is(err, ErrEnrollExpired):
			code = "expired"
		case errors.Is(err, ErrEnrollState):
			code = "not_pending"
		}
		s.redirect(w, r, "/machines", map[string][]string{"err": {code}})
		return
	}
	s.dropReplacedMachines(ctx, e.MachineID, m.ID, "replaced by a new enrollment")
	_ = s.store.AddEvent(ctx, "info", "enrollment", m.ID, fmt.Sprintf("Machine approved: %s", m.MachineName), now)
	s.broker.Publish()
	s.redirect(w, r, "/machines", map[string][]string{"ok": {"approved"}})
}

func (s *Server) dropReplacedMachines(ctx context.Context, reportedID, keepID, reason string) {
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		return
	}
	for _, m := range machines {
		// The enrollment transaction has already revoked the rows it replaced.
		// Drop only those revoked sockets: an active machine with the same
		// reported id may be a newer enrollment that finished first.
		if m.ID != keepID && m.ReportedMachineID == reportedID && m.Status == StatusRevoked && s.hub.IsConnected(m.ID) {
			s.hub.Drop(m.ID, reason)
			_ = s.store.AddEvent(ctx, "warning", "machine", m.ID, fmt.Sprintf("Machine replaced by a new enrollment: %s", m.MachineName), time.Now().UTC())
		}
	}
}

func (s *Server) handleEnrollmentReject(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	e, err := s.store.EnrollmentByID(ctx, id)
	if err != nil {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.store.RejectEnrollment(ctx, id, time.Now().UTC()); err != nil {
		code := "bad_request"
		if errors.Is(err, ErrEnrollState) {
			code = "not_pending"
		}
		s.redirect(w, r, "/machines", map[string][]string{"err": {code}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "enrollment", "", fmt.Sprintf("Enrollment rejected: %s", e.MachineName), time.Now().UTC())
	s.broker.Publish()
	s.redirect(w, r, "/machines", map[string][]string{"ok": {"rejected"}})
}

// --- jobs ---

func validRunStatus(status string) bool {
	switch status {
	case RunRunning, RunSuccess, RunWarning, RunFailed, RunInterrupted:
		return true
	}
	return false
}

func validJobSort(raw string) string {
	switch raw {
	case "oldest", "machine", "backup", "status", "duration", "storage", "uploaded":
		return raw
	}
	return "started"
}

// queryJobRuns applies the shared jobs filters (status, machine, group,
// search and sort) for both the page and CSV/JSON exports.
func (s *Server) queryJobRuns(r *http.Request, limit int) ([]Machine, []Run, error) {
	ctx := r.Context()
	viewer := viewerFromCtx(r)
	allMachines, err := s.store.ListMachines(ctx)
	if err != nil {
		return nil, nil, err
	}
	machines := filterMachinesForViewer(allMachines, viewer)
	status := r.URL.Query().Get("status")
	if !validRunStatus(status) {
		status = ""
	}
	filter := RunFilter{
		MachineID: r.URL.Query().Get("machine"),
		Status:    status,
		Search:    strings.TrimSpace(r.URL.Query().Get("search")),
		Sort:      validJobSort(r.URL.Query().Get("sort")),
		Limit:     limit,
	}
	group := cleanField(r.URL.Query().Get("group"), 80)
	if viewer.Restricted() || group != "" {
		var ids []string
		for _, m := range machines {
			if group != "" && m.GroupName != group {
				continue
			}
			ids = append(ids, m.ID)
		}
		if len(ids) == 0 {
			return machines, nil, nil
		}
		filter.MachineIDs = ids
	}
	runs, err := s.store.ListRuns(ctx, filter)
	if err != nil {
		return machines, nil, err
	}
	runs = filterRunsForViewer(runs, viewer)
	return machines, runs, nil
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	base := s.cfg.ExternalBase(r)
	connected := s.hub.ConnectedIDs()
	page := jobsPage{basePage: s.newBasePage(r, "Backup Jobs", "jobs", true)}
	page.StatusFilter = r.URL.Query().Get("status")
	if !validRunStatus(page.StatusFilter) {
		page.StatusFilter = ""
	}
	page.MachineFilter = r.URL.Query().Get("machine")
	page.GroupFilter = cleanField(r.URL.Query().Get("group"), 80)
	page.Search = strings.TrimSpace(r.URL.Query().Get("search"))
	page.Sort = validJobSort(r.URL.Query().Get("sort"))
	page.Filtered = page.StatusFilter != "" || page.MachineFilter != "" || page.GroupFilter != "" || page.Search != ""
	page.View = "table"
	if r.URL.Query().Get("view") == "cards" {
		page.View = "cards"
	}
	jobsQuery := r.URL.Query()
	jobsQuery.Del("view")
	jobsQuery.Del("partial")
	jobsQuery.Del("ok")
	jobsQuery.Del("err")
	jcards := cloneValues(jobsQuery)
	jcards.Set("view", "cards")
	jtable := cloneValues(jobsQuery)
	jtable.Set("view", "table")
	page.CardsURL = base + "/jobs"
	if enc := jcards.Encode(); enc != "" {
		page.CardsURL += "?" + enc
	}
	page.TableURL = base + "/jobs"
	if enc := jtable.Encode(); enc != "" {
		page.TableURL += "?" + enc
	}
	jobQ := map[string]string{}
	if page.StatusFilter != "" {
		jobQ["status"] = page.StatusFilter
	}
	if page.MachineFilter != "" {
		jobQ["machine"] = page.MachineFilter
	}
	if page.GroupFilter != "" {
		jobQ["group"] = page.GroupFilter
	}
	if page.Search != "" {
		jobQ["search"] = page.Search
	}
	if page.Sort != "started" {
		jobQ["sort"] = page.Sort
	}
	page.ExportCSV = base + "/export/jobs.csv" + filterQuery(jobQ)
	page.ExportJSON = base + "/export/jobs.json" + filterQuery(jobQ)
	jobPrefs := s.requestPreferences(r)
	rowLimit := jobPrefs.TableRows
	if rowLimit <= 0 {
		rowLimit = 200
	}
	machines, runs, err := s.queryJobRuns(r, rowLimit)
	if err != nil {
		s.pageLoadError(w, r, "jobs", err)
		return
	}
	groups := map[string]bool{}
	for _, m := range machines {
		page.Machines = append(page.Machines, toMachineView(m, connected[m.ID], base))
		if g := strings.TrimSpace(m.GroupName); g != "" && !groups[g] {
			groups[g] = true
			page.AllGroups = append(page.AllGroups, g)
		}
	}
	sort.Strings(page.AllGroups)
	for i := range runs {
		page.Runs = append(page.Runs, toRunView(runs[i], base))
	}
	page.RunsTable = runTableView{Runs: page.Runs, HiddenColumns: hiddenColumnList(jobPrefs.JobHiddenColumns, jobOptionalColumns), Language: jobPrefs.Language}
	s.render(w, r, "jobs.html", page)
}

func (s *Server) handleJob(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.GetRun(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		s.renderMessage(w, r, http.StatusNotFound, "Job not found", "Job not found", "That backup run is not in the retained history.")
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "job", err)
		return
	}
	viewer := viewerFromCtx(r)
	if viewer.Restricted() {
		if !viewer.AllowsBackupID(run.MachineID, run.BackupID) {
			s.renderMessage(w, r, http.StatusNotFound, "Job not found", "Job not found", "That backup run is not available to this account.")
			return
		}
	}
	base := s.cfg.ExternalBase(r)
	rule, err := s.store.GetJobRule(r.Context(), run.MachineID, run.BackupID)
	if err != nil {
		s.pageLoadError(w, r, "job rule", err)
		return
	}
	rule.NotifyMode = normalizeNotifyLevel(rule.NotifyMode)
	page := jobPage{basePage: s.newBasePage(r, run.BackupName, "jobs", true), Run: toRunView(run, base), Rule: rule, RuleSet: true}
	now := time.Now().UTC()
	rangeDays := 30
	switch r.URL.Query().Get("range") {
	case "7":
		rangeDays = 7
	case "14":
		rangeDays = 14
	case "90":
		rangeDays = 90
	}
	metrics, err := s.jobMetrics(r.Context(), run.MachineID, run.BackupID, rangeDays, now)
	if err != nil {
		s.pageLoadError(w, r, "job metrics", err)
		return
	}
	page.Metrics, page.RangeDays, page.ChartURL = metrics, rangeDays, base+"/jobs/"+run.ID
	if m, err := s.store.GetMachine(r.Context(), run.MachineID); err == nil {
		if st, err := s.store.RestoreTestStatus(r.Context(), m, run.BackupID, run.BackupName, now); err == nil {
			v := toRestoreTestJobView(st, now)
			page.RestoreStatus = &v
		}
	}
	tests, err := s.store.ListRestoreTests(r.Context(), run.MachineID, run.BackupID, 50)
	if err != nil {
		s.pageLoadError(w, r, "restore tests", err)
		return
	}
	for _, rt := range tests {
		page.RestoreTests = append(page.RestoreTests, toRestoreTestView(rt))
	}
	s.render(w, r, "job.html", page)
}

// --- events ---

func validEventLevel(level string) bool {
	return level == "info" || level == "warning" || level == "error"
}

var eventCategories = map[string]bool{
	"enrollment": true, "connection": true, "job": true, "control": true,
	"ingest": true, "security": true, "system": true, "machine": true,
	"config": true, "restore": true, "alert": true,
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	base := s.cfg.ExternalBase(r)
	q := r.URL.Query()
	page := eventsPage{basePage: s.newBasePage(r, "Event Logs", "events", true)}
	page.LevelFilter = q.Get("level")
	if !validEventLevel(page.LevelFilter) {
		page.LevelFilter = ""
	}
	page.CatFilter = q.Get("category")
	if !eventCategories[page.CatFilter] {
		page.CatFilter = ""
	}
	page.MachineFilter = q.Get("machine")
	page.Search = cleanField(q.Get("q"), 200)
	page.Filtered = page.LevelFilter != "" || page.CatFilter != "" || page.MachineFilter != "" || page.Search != ""
	evQ := map[string]string{}
	if page.LevelFilter != "" {
		evQ["level"] = page.LevelFilter
	}
	if page.CatFilter != "" {
		evQ["category"] = page.CatFilter
	}
	if page.MachineFilter != "" {
		evQ["machine"] = page.MachineFilter
	}
	if page.Search != "" {
		evQ["q"] = page.Search
	}
	page.ExportCSV = base + "/export/events.csv" + filterQuery(evQ)
	page.ExportJSON = base + "/export/events.json" + filterQuery(evQ)
	viewer := viewerFromCtx(r)
	allMachines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.pageLoadError(w, r, "events machines", err)
		return
	}
	machines := filterMachinesForViewer(allMachines, viewer)
	connected := s.hub.ConnectedIDs()
	for _, m := range machines {
		page.Machines = append(page.Machines, toMachineView(m, connected[m.ID], base))
	}
	allowed := machineIDSet(machines)
	var events []Event
	skip := viewer.Restricted() && (len(machines) == 0 || (page.MachineFilter != "" && !allowed[page.MachineFilter]))
	if !skip {
		rowLimit := s.requestPreferences(r).TableRows
		if rowLimit <= 0 {
			rowLimit = 200
		}
		filter := EventFilter{Level: page.LevelFilter, Category: page.CatFilter, MachineID: page.MachineFilter, Query: page.Search, Limit: rowLimit}
		if viewer.Restricted() {
			filter.MachineIDs = machineIDsFromSet(allowed)
		}
		events, err = s.store.ListEvents(ctx, filter)
		if err != nil {
			s.pageLoadError(w, r, "events", err)
			return
		}
		events = filterEventsForViewer(events, viewer)
	}
	names := machineNameMap(machines)
	for _, e := range events {
		page.Events = append(page.Events, toEventView(e, names, base))
	}
	s.render(w, r, "events.html", page)
}

// --- settings ---

func (s *Server) retentionDays(ctx context.Context) int {
	v, ok, err := s.store.GetSetting(ctx, "retention_days")
	if err == nil && ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 3650 {
			return n
		}
	}
	return 30
}

func (s *Server) putReveal(url, label string, now time.Time) string {
	id := newRandomID(16)
	s.revealMu.Lock()
	defer s.revealMu.Unlock()
	for k, v := range s.reveals {
		if !v.Expires.After(now) {
			delete(s.reveals, k)
		}
	}
	s.reveals[id] = revealEntry{URL: url, Label: label, Expires: now.Add(5 * time.Minute)}
	return id
}

func (s *Server) takeReveal(id string, now time.Time) (revealEntry, bool) {
	if id == "" {
		return revealEntry{}, false
	}
	s.revealMu.Lock()
	defer s.revealMu.Unlock()
	e, ok := s.reveals[id]
	if !ok {
		return revealEntry{}, false
	}
	delete(s.reveals, id)
	if !e.Expires.After(now) {
		return revealEntry{}, false
	}
	return e, true
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	page := settingsPage{basePage: s.newBasePage(r, "Settings", "settings", false)}
	page.RetentionDays = s.retentionDays(ctx)
	page.DashboardAllowlist = s.stringSetting(ctx, "security.allowlist.dashboard")
	page.APIAllowlist = s.stringSetting(ctx, "security.allowlist.api")
	page.Summary = s.summarySettings(ctx)
	page.RestorePending = s.store.PendingRestore()
	tokens, err := s.store.ListEnrollmentTokens(ctx)
	if err != nil {
		s.pageLoadError(w, r, "settings tokens", err)
		return
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.pageLoadError(w, r, "settings machines", err)
		return
	}
	if orgs, err := s.store.ListOrganizations(ctx); err == nil {
		counts := map[string]int{}
		for _, m := range machines {
			counts[machineOrganizationID(m)]++
		}
		page.Summary.Organizations = buildOrganizationViews(orgs, counts, page.Summary.OrganizationID)
	}
	page.Version = s.versionSettings(ctx, machines)
	page.ConsoleVersion = s.consoleVersionSettings(ctx)
	page.SSO = s.ssoSettings(ctx)
	page.SSO.RedirectURI = s.cfg.ExternalBase(r) + "/sso/callback"
	page.PSA = s.psaSettings(ctx)
	page.PSA.CallbackURL = s.cfg.ExternalBase(r) + "/integrations/psa/callback"
	connectors, err := s.store.ListConnectors(ctx)
	if err != nil {
		s.pageLoadError(w, r, "settings connectors", err)
		return
	}
	apiKeys, err := s.store.ListAPIKeys(ctx)
	if err != nil {
		s.pageLoadError(w, r, "settings api keys", err)
		return
	}
	groupSet := map[string]bool{}
	for _, m := range machines {
		if g := strings.TrimSpace(m.GroupName); g != "" {
			groupSet[g] = true
		}
	}
	for g := range groupSet {
		page.APIKeyGroups = append(page.APIKeyGroups, g)
	}
	sort.Strings(page.APIKeyGroups)
	page.APIKeyMachines = machines
	for _, k := range apiKeys {
		access := "All machines"
		if len(k.Machines) > 0 || len(k.Groups) > 0 {
			parts := []string{}
			if len(k.Machines) > 0 {
				parts = append(parts, fmt.Sprintf("%d machines", len(k.Machines)))
			}
			if len(k.Groups) > 0 {
				parts = append(parts, fmt.Sprintf("%d groups", len(k.Groups)))
			}
			access = strings.Join(parts, ", ")
		}
		if k.RateLimitPerMinute > 0 {
			access += fmt.Sprintf(" · %d req/min", k.RateLimitPerMinute)
		}
		v := apiKeyView{ID: k.ID, Label: k.Label, Prefix: k.Prefix, Scope: k.Scope, AccessSummary: access, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt, RevokedAt: k.RevokedAt, ExpiresAt: k.ExpiresAt}
		switch {
		case k.RevokedAt != nil:
			v.Status, v.StatusClass = "Revoked", "muted"
		case k.ExpiresAt != nil && !k.ExpiresAt.After(now):
			v.Status, v.StatusClass = "Expired", "muted"
		default:
			v.Status, v.StatusClass = "Active", "success"
		}
		if isIntegrationAPIKey(k) {
			page.IntegrationKeys = append(page.IntegrationKeys, v)
		} else {
			page.APIKeys = append(page.APIKeys, v)
		}
	}
	names := machineNameMap(machines)
	for _, c := range connectors {
		page.Connectors = append(page.Connectors, toConnectorView(c, names[c.MachineID]))
	}
	for _, t := range tokens {
		v := tokenView{EnrollmentToken: t}
		switch {
		case t.UsedAt != nil:
			v.Status, v.StatusClass = "Used", "success"
			v.UsedByName = names[t.UsedBy]
			if v.UsedByName == "" {
				v.UsedByName = "a machine"
			}
		case t.Expired(now):
			v.Status, v.StatusClass = "Expired", "muted"
		default:
			v.Status, v.StatusClass = "Active", "info"
		}
		page.Tokens = append(page.Tokens, v)
	}
	page.Notify = notificationView{NotificationSettings: s.notificationSettings(ctx)}
	page.Notify.NtfyTokenSaved = page.Notify.NtfyToken != ""
	page.Notify.WebhookSecretSaved = page.Notify.WebhookSecret != ""
	page.Notify.NtfyPaused = s.channelPaused(ctx, "ntfy")
	page.Notify.EmailPaused = s.channelPaused(ctx, "email")
	page.Notify.EventKeys = notificationEventKeys
	webhooks, err := s.store.ListWebhooks(ctx)
	if err != nil {
		s.pageLoadError(w, r, "settings webhooks", err)
		return
	}
	for _, wh := range webhooks {
		page.Webhooks = append(page.Webhooks, toWebhookView(wh, s.channelPaused(ctx, webhookChannelName(wh.ID))))
	}
	groups := map[string]bool{}
	for _, m := range machines {
		if g := strings.TrimSpace(m.GroupName); g != "" {
			groups[g] = true
		}
	}
	var groupNames []string
	for g := range groups {
		groupNames = append(groupNames, g)
	}
	sort.Strings(groupNames)
	for _, g := range groupNames {
		rule, err := s.store.GetGroupNotifyRule(ctx, g)
		if err != nil {
			s.pageLoadError(w, r, "group notification rules", err)
			return
		}
		page.GroupNotify = append(page.GroupNotify, groupNotifyView{GroupName: g, NotifyLevel: rule.NotifyLevel, EmailTo: rule.EmailTo, NtfyTopic: rule.NtfyTopic})
	}
	// Never send stored secrets back into HTML inputs.
	page.Notify.NtfyToken, page.Notify.SMTPPassword, page.Notify.WebhookSecret = "", "", ""
	if server, topic := strings.TrimSpace(page.Notify.NtfyServer), strings.TrimSpace(page.Notify.NtfyTopic); server != "" && topic != "" {
		page.NtfySubscribeURL = strings.TrimRight(server, "/") + "/" + url.PathEscape(topic)
		page.NtfyQRURL = s.cfg.ExternalBase(r) + "/settings/ntfy-qr.png"
	}
	if id := r.URL.Query().Get("reveal"); id != "" {
		if rev, ok := s.takeReveal(id, now); ok {
			page.NewTokenURL = rev.URL
			page.NewTokenLabel = rev.Label
		} else {
			page.Notice = ""
			page.Error = "The one-time token display expired or was already viewed. Create another token if you did not copy it."
		}
	}
	if id := r.URL.Query().Get("reveal_webhook"); id != "" {
		if rev, ok := s.takeReveal(id, now); ok {
			page.NewWebhookSecret = rev.URL
			page.NewWebhookLabel = rev.Label
		} else {
			page.Error = "The one-time webhook signing secret display expired or was already viewed. Rotate the secret again if you did not copy it."
		}
	}
	if id := r.URL.Query().Get("reveal_key"); id != "" {
		if rev, ok := s.takeReveal(id, now); ok {
			page.NewAPIKey = rev.URL
			page.NewAPIKeyLabel = rev.Label
		} else {
			page.Notice = ""
			page.Error = "The one-time API key display expired or was already viewed. Create another key if you did not copy it."
		}
	}
	s.render(w, r, "settings.html", page)
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	label := cleanField(r.PostForm.Get("label"), 80)
	if label == "" {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"token_label"}})
		return
	}
	hours, err := strconv.Atoi(r.PostForm.Get("expiry_hours"))
	if err != nil || hours < 1 || hours > 720 {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"token_expiry"}})
		return
	}
	token := newEnrollmentToken()
	expires := now.Add(time.Duration(hours) * time.Hour)
	if _, err := s.store.CreateEnrollmentToken(ctx, label, sha256Hex(token), tokenPrefix(token), now, expires); err != nil {
		http.Error(w, "could not create token", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", fmt.Sprintf("Enrollment token created: %s", label), now)
	url := s.cfg.ExternalBase(r) + "/remotecontrol/register?enrollment_token=" + token
	reveal := s.putReveal(url, label, now)
	s.broker.Publish()
	s.redirect(w, r, "/settings", map[string][]string{"reveal": {reveal}, "ok": {"token_created"}})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	current, next, confirm := r.PostForm.Get("current_password"), r.PostForm.Get("new_password"), r.PostForm.Get("confirm_password")
	user, err := s.store.GetUser(ctx, sess.UserID)
	if err != nil || !verifyPassword(user.PasswordHash, current) {
		s.redirect(w, r, "/preferences#password", map[string][]string{"err": {"password"}})
		return
	}
	if len(next) < 10 || len(next) > 256 {
		s.redirect(w, r, "/preferences#password", map[string][]string{"err": {"weak_password"}})
		return
	}
	if next != confirm {
		s.redirect(w, r, "/preferences#password", map[string][]string{"err": {"mismatch"}})
		return
	}
	newHash, err := hashPassword(next)
	if err != nil {
		s.redirect(w, r, "/preferences#password", map[string][]string{"err": {"weak_password"}})
		return
	}
	if err := s.store.UpdateUserPassword(ctx, sess.UserID, newHash); err != nil {
		http.Error(w, "could not update password", http.StatusInternalServerError)
		return
	}
	if err := s.store.DeleteOtherSessions(ctx, sess.IDHash); err != nil {
		s.log.Error("password changed but other sessions were not cleared", "err", err)
		s.redirect(w, r, "/preferences#password", map[string][]string{"err": {"session_cleanup"}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", user.Username+" changed their password", time.Now().UTC())
	s.broker.Publish()
	s.redirect(w, r, "/preferences#password", map[string][]string{"ok": {"password"}})
}

func (s *Server) handleRetention(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	days, err := strconv.Atoi(r.PostForm.Get("retention_days"))
	if err != nil || days < 1 || days > 3650 {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"retention"}})
		return
	}
	now := time.Now().UTC()
	if err := s.store.SetSetting(ctx, "retention_days", strconv.Itoa(days)); err != nil {
		http.Error(w, "could not save retention", http.StatusInternalServerError)
		return
	}
	if err := s.store.Prune(ctx, now, days); err != nil {
		http.Error(w, "could not prune history", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "system", "", fmt.Sprintf("History retention set to %d days", days), now)
	s.broker.Publish()
	s.redirect(w, r, "/settings", map[string][]string{"ok": {"retention"}})
}

// --- read-only JSON API ---

type apiSettingsDTO struct {
	Version      int64      `json:"version"`
	AckedVersion *int64     `json:"ackedVersion"`
	AckedAt      *time.Time `json:"ackedAt"`
	Error        string     `json:"error,omitempty"`
}

type apiMachineDTO struct {
	ID                string         `json:"id"`
	MachineName       string         `json:"machineName"`
	ReportedMachineID string         `json:"reportedMachineId"`
	Version           string         `json:"version"`
	OS                string         `json:"os"`
	PackageType       string         `json:"packageType"`
	Status            string         `json:"status"`
	Connected         bool           `json:"connected"`
	LastError         string         `json:"lastError,omitempty"`
	CreatedAt         time.Time      `json:"createdAt"`
	ApprovedAt        time.Time      `json:"approvedAt"`
	LastConnectedAt   *time.Time     `json:"lastConnectedAt"`
	LastSeenAt        *time.Time     `json:"lastSeenAt"`
	ReportingState    string         `json:"reportingState,omitempty"`
	Settings          apiSettingsDTO `json:"settings"`
}

type apiEnrollmentDTO struct {
	ID          string    `json:"id"`
	MachineName string    `json:"machineName"`
	MachineID   string    `json:"machineId"`
	Version     string    `json:"version"`
	OS          string    `json:"os"`
	PackageType string    `json:"packageType"`
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

type apiRunDTO struct {
	ID                string     `json:"id"`
	MachineID         string     `json:"machineId"`
	MachineName       string     `json:"machineName"`
	BackupID          string     `json:"backupId"`
	BackupName        string     `json:"backupName"`
	Operation         string     `json:"operation"`
	StartedAt         time.Time  `json:"startedAt"`
	EndedAt           *time.Time `json:"endedAt"`
	Status            string     `json:"status"`
	Result            string     `json:"result,omitempty"`
	ErrorMessage      string     `json:"errorMessage,omitempty"`
	Phase             string     `json:"phase,omitempty"`
	Progress          float64    `json:"progress"`
	FilesProcessed    int64      `json:"filesProcessed"`
	BytesProcessed    int64      `json:"bytesProcessed"`
	FilesTotal        int64      `json:"filesTotal"`
	BytesTotal        int64      `json:"bytesTotal"`
	CountingFiles     bool       `json:"countingFiles"`
	CurrentFile       string     `json:"currentFile,omitempty"`
	CurrentFileOffset int64      `json:"currentFileOffset"`
	ActiveTransfers   int64      `json:"activeTransfers"`
	BackendEvents     int64      `json:"backendEvents"`
	LogEntries        int64      `json:"logEntries"`
	UpdatedAt         time.Time  `json:"updatedAt"`
}

type apiEventDTO struct {
	ID          int64     `json:"id"`
	Time        time.Time `json:"time"`
	Level       string    `json:"level"`
	Category    string    `json:"category"`
	MachineID   string    `json:"machineId,omitempty"`
	MachineName string    `json:"machineName,omitempty"`
	Message     string    `json:"message"`
}

func toAPIMachine(m Machine, connected bool) apiMachineDTO {
	return apiMachineDTO{
		ID: m.ID, MachineName: m.MachineName, ReportedMachineID: m.ReportedMachineID, Version: m.Version, OS: m.OS,
		PackageType: m.PackageType, Status: m.Status, Connected: connected, LastError: m.LastError,
		CreatedAt: m.CreatedAt, ApprovedAt: m.ApprovedAt, LastConnectedAt: m.LastConnectedAt, LastSeenAt: m.LastSeenAt,
		ReportingState: m.ReportingState,
		Settings:       apiSettingsDTO{Version: m.SettingsVersion, AckedVersion: m.SettingsAckedVersion, AckedAt: m.SettingsAckedAt, Error: m.SettingsError},
	}
}

func toAPIRun(r Run) apiRunDTO {
	return apiRunDTO{
		ID: r.ID, MachineID: r.MachineID, MachineName: r.MachineName, BackupID: r.BackupID, BackupName: r.BackupName,
		Operation: r.Operation, StartedAt: r.StartedAt, EndedAt: r.EndedAt, Status: r.Status, Result: r.Result,
		ErrorMessage: r.ErrorMessage, Phase: r.Phase, Progress: r.Progress, FilesProcessed: r.FilesProcessed,
		BytesProcessed: r.BytesProcessed, FilesTotal: r.FilesTotal, BytesTotal: r.BytesTotal, CountingFiles: r.CountingFiles,
		CurrentFile: r.CurrentFile, CurrentFileOffset: r.CurrentFileOffset, ActiveTransfers: r.ActiveTransfers,
		BackendEvents: r.BackendEvents, LogEntries: r.LogEntries, UpdatedAt: r.UpdatedAt,
	}
}

func (s *Server) handleAPIOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	viewer := viewerFromCtx(r)
	machines, _, ids, err := s.visibleMachines(ctx, viewer)
	if err != nil {
		s.apiLoadError(w, "overview machines", err)
		return
	}
	connected := s.hub.ConnectedIDs()
	var pending []Enrollment
	if hasAdminSession(r) && viewer.IsAdmin() && viewer.InRootOrganization() {
		pending, err = s.store.PendingEnrollments(ctx, now)
		if err != nil {
			s.apiLoadError(w, "overview pending enrollments", err)
			return
		}
	}
	summary, err := s.scopedRunSummary(ctx, viewer, now, ids)
	if err != nil {
		s.apiLoadError(w, "overview run summary", err)
		return
	}
	var runningRuns []Run
	var events []Event
	if viewer.Unrestricted() || len(ids) > 0 {
		runningRuns, err = s.store.ListRuns(ctx, RunFilter{MachineIDs: ids, Status: RunRunning, Limit: 100})
		if err != nil {
			s.apiLoadError(w, "overview running runs", err)
			return
		}
		runningRuns = filterRunsForViewer(runningRuns, viewer)
		events, err = s.store.ListEvents(ctx, EventFilter{MachineIDs: ids, Limit: 10})
		if err != nil {
			s.apiLoadError(w, "overview events", err)
			return
		}
		events = filterEventsForViewer(events, viewer)
	}
	names := machineNameMap(machines)

	var active, online, revoked int
	for _, m := range machines {
		switch m.Status {
		case StatusActive:
			active++
			if connected[m.ID] {
				online++
			}
		case StatusRevoked:
			revoked++
		}
	}
	runningDTOs := make([]apiRunDTO, 0, len(runningRuns))
	for i := range runningRuns {
		runningDTOs = append(runningDTOs, toAPIRun(runningRuns[i]))
	}
	pendingDTOs := make([]apiEnrollmentDTO, 0, len(pending))
	for _, e := range pending {
		pendingDTOs = append(pendingDTOs, apiEnrollmentDTO{ID: e.ID, MachineName: e.MachineName, MachineID: e.MachineID, Version: e.Version, OS: e.OS, PackageType: e.PackageType, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt})
	}
	eventDTOs := make([]apiEventDTO, 0, len(events))
	for _, e := range events {
		eventDTOs = append(eventDTOs, apiEventDTO{ID: e.ID, Time: e.Time, Level: e.Level, Category: e.Category, MachineID: e.MachineID, MachineName: names[e.MachineID], Message: e.Message})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"time":         now,
		"machines":     map[string]int{"active": active, "connected": online, "pending": len(pending), "revoked": revoked},
		"jobs":         map[string]int{"running": summary.Running, "last24h": summary.Last24h, "success24h": summary.Success24h, "failed24h": summary.Failed24h},
		"pending":      pendingDTOs,
		"running":      runningDTOs,
		"recentEvents": eventDTOs,
	})
}

func (s *Server) handleAPIMachines(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	viewer := viewerFromCtx(r)
	machines, _, _, err := s.visibleMachines(ctx, viewer)
	if err != nil {
		s.apiLoadError(w, "machines", err)
		return
	}
	connected := s.hub.ConnectedIDs()
	out := make([]apiMachineDTO, 0, len(machines))
	for _, m := range machines {
		out = append(out, toAPIMachine(m, connected[m.ID]))
	}
	var pending []Enrollment
	if hasAdminSession(r) && viewer.IsAdmin() && viewer.InRootOrganization() {
		pending, err = s.store.PendingEnrollments(ctx, time.Now().UTC())
		if err != nil {
			s.apiLoadError(w, "pending enrollments", err)
			return
		}
	}
	pendingOut := make([]apiEnrollmentDTO, 0, len(pending))
	for _, e := range pending {
		pendingOut = append(pendingOut, apiEnrollmentDTO{ID: e.ID, MachineName: e.MachineName, MachineID: e.MachineID, Version: e.Version, OS: e.OS, PackageType: e.PackageType, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"machines": out, "pending": pendingOut})
}

func queryInt(r *http.Request, key string, def, min, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(key))
	if err != nil {
		return def
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

func (s *Server) handleAPIJobs(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	if !validRunStatus(status) {
		status = ""
	}
	viewer := viewerFromCtx(r)
	machines, allowed, ids, err := s.visibleMachines(r.Context(), viewer)
	if err != nil {
		s.apiLoadError(w, "jobs machines", err)
		return
	}
	_ = machines
	machineFilter := r.URL.Query().Get("machine")
	var runs []Run
	skip := viewer.Restricted() && (len(ids) == 0 || (machineFilter != "" && !allowed[machineFilter]))
	if !skip {
		runs, err = s.store.ListRuns(r.Context(), RunFilter{MachineID: machineFilter, MachineIDs: ids, Status: status, Limit: queryInt(r, "limit", 100, 1, 500)})
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "could not load jobs")
			return
		}
		runs = filterRunsForViewer(runs, viewer)
	}
	out := make([]apiRunDTO, 0, len(runs))
	for _, run := range runs {
		out = append(out, toAPIRun(run))
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

func (s *Server) handleAPIEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	level := q.Get("level")
	if !validEventLevel(level) {
		level = ""
	}
	category := q.Get("category")
	if !eventCategories[category] {
		category = ""
	}
	viewer := viewerFromCtx(r)
	machines, allowed, ids, err := s.visibleMachines(r.Context(), viewer)
	if err != nil {
		s.apiLoadError(w, "events machines", err)
		return
	}
	machineFilter := q.Get("machine")
	var events []Event
	skip := viewer.Restricted() && (len(ids) == 0 || (machineFilter != "" && !allowed[machineFilter]))
	if !skip {
		events, err = s.store.ListEvents(r.Context(), EventFilter{Level: level, Category: category, MachineID: machineFilter, MachineIDs: ids, Limit: queryInt(r, "limit", 100, 1, 1000)})
		if err != nil {
			s.apiLoadError(w, "events", err)
			return
		}
		events = filterEventsForViewer(events, viewer)
	}
	names := machineNameMap(machines)
	out := make([]apiEventDTO, 0, len(events))
	for _, e := range events {
		out = append(out, apiEventDTO{ID: e.ID, Time: e.Time, Level: e.Level, Category: e.Category, MachineID: e.MachineID, MachineName: names[e.MachineID], Message: e.Message})
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}

package console

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type preferencesPage struct {
	basePage
	Prefs               UserPreferences
	MachineColumns      []columnPrefOption
	JobColumns          []columnPrefOption
	DashboardOrderOpts  []dashboardOrderOption
	Languages           []localeInfo
	TOTPEnabled         bool
	TOTPPending         bool
	TOTPSecret          string
	WebAuthnCredentials []webAuthnCredentialView
	TwoFactorEnabled    bool
	HasLocalPassword    bool
	NewRecoveryCodes    string
}

type webAuthnCredentialView struct {
	ID         string
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

type columnPrefOption struct {
	Key   string
	Label string
	Show  bool
}

type dashboardOrderOption struct {
	Key      string
	Label    string
	Selected int
}

func columnOptions(hiddenRaw string, keys []string) []columnPrefOption {
	hidden := map[string]bool{}
	for _, key := range hiddenColumnList(hiddenRaw, keys) {
		hidden[key] = true
	}
	out := make([]columnPrefOption, 0, len(keys))
	for _, key := range keys {
		out = append(out, columnPrefOption{Key: key, Label: defaultString(columnLabels[key], key), Show: !hidden[key]})
	}
	return out
}

func dashboardOrderOptions(raw string) []dashboardOrderOption {
	order := dashboardSections(raw)
	index := map[string]int{}
	for i, key := range order {
		index[key] = i + 1
	}
	out := make([]dashboardOrderOption, 0, len(defaultDashboardSections))
	for _, key := range defaultDashboardSections {
		out = append(out, dashboardOrderOption{Key: key, Label: defaultString(dashboardSectionLabels[key], key), Selected: index[key]})
	}
	return out
}

func (s *Server) requestPreferences(r *http.Request) UserPreferences {
	if sess, ok := r.Context().Value(sessionCtxKey).(Session); ok {
		if prefs, err := s.store.GetUserPreferences(r.Context(), sess.UserID); err == nil {
			return prefs
		}
		return defaultUserPreferences(sess.UserID)
	}
	return defaultUserPreferences(0)
}

func (s *Server) handlePreferences(w http.ResponseWriter, r *http.Request) {
	prefs := s.requestPreferences(r)
	page := preferencesPage{
		basePage:           s.newBasePage(r, "Preferences", "preferences", false),
		Prefs:              prefs,
		MachineColumns:     columnOptions(prefs.MachineHiddenColumns, machineOptionalColumns),
		JobColumns:         columnOptions(prefs.JobHiddenColumns, jobOptionalColumns),
		DashboardOrderOpts: dashboardOrderOptions(prefs.DashboardOrder),
	}
	for _, code := range localeCatalogOrder {
		page.Languages = append(page.Languages, localeInfo{Code: code, Name: localeCatalogNames[code]})
	}
	if sess, ok := r.Context().Value(sessionCtxKey).(Session); ok {
		ctx := r.Context()
		if user, err := s.store.GetUser(ctx, sess.UserID); err == nil {
			page.HasLocalPassword = user.PasswordHash != "" && user.PasswordHash != "!sso"
		}
		if encrypted, enabled, _, err := s.store.GetTOTP(ctx, sess.UserID); err == nil && encrypted != "" {
			page.TOTPEnabled = enabled
			if !enabled {
				if secret, derr := decryptWithStore(ctx, s.store, encrypted); derr == nil {
					page.TOTPPending = true
					page.TOTPSecret = secret
				}
			}
		}
		creds, err := s.store.ListWebAuthnCredentials(ctx, sess.UserID)
		if err != nil {
			s.pageLoadError(w, r, "webauthn credentials", err)
			return
		}
		for _, cred := range creds {
			page.WebAuthnCredentials = append(page.WebAuthnCredentials, webAuthnCredentialView{
				ID: cred.ID, Name: cred.Name, CreatedAt: cred.CreatedAt, LastUsedAt: cred.LastUsedAt,
			})
		}
		page.TwoFactorEnabled = page.TOTPEnabled || len(page.WebAuthnCredentials) > 0
	}
	if id := r.URL.Query().Get("reveal"); id != "" {
		if rev, ok := s.takeReveal(id, time.Now().UTC()); ok {
			page.NewRecoveryCodes = rev.URL
		} else {
			page.Error = "The one-time recovery code display expired or was already viewed."
		}
	}
	s.render(w, r, "preferences.html", page)
}

func hiddenFromSelected(selected []string, keys []string) string {
	shown := map[string]bool{}
	for _, value := range selected {
		shown[strings.ToLower(strings.TrimSpace(value))] = true
	}
	var hidden []string
	for _, key := range keys {
		if !shown[key] {
			hidden = append(hidden, key)
		}
	}
	return strings.Join(hidden, ",")
}

func dashboardOrderFromForm(r *http.Request) (string, bool) {
	type pair struct {
		key   string
		order int
	}
	pairs := make([]pair, 0, len(defaultDashboardSections))
	for _, key := range defaultDashboardSections {
		value := strings.TrimSpace(r.PostForm.Get("dash_order_" + key))
		order, err := strconv.Atoi(value)
		if err != nil || order < 1 || order > len(defaultDashboardSections) {
			return "", false
		}
		pairs = append(pairs, pair{key: key, order: order})
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		return pairs[i].order < pairs[j].order
	})
	keys := make([]string, 0, len(pairs))
	for _, p := range pairs {
		keys = append(keys, p.key)
	}
	return normalizeDashboardOrder(strings.Join(keys, ",")), true
}

func parsePreferenceRows(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return n
}

func validPreferenceRows(rows int) bool {
	switch rows {
	case 10, 25, 50, 100, 200:
		return true
	}
	return false
}

func (s *Server) handlePreferencesSave(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	rows := parsePreferenceRows(r.PostForm.Get("table_rows"))
	if !validPreferenceRows(rows) {
		s.redirect(w, r, "/preferences", map[string][]string{"err": {"preferences_invalid"}})
		return
	}
	current, err := s.store.GetUserPreferences(ctx, sess.UserID)
	if err != nil {
		http.Error(w, "could not load preferences", http.StatusInternalServerError)
		return
	}
	prefs := current
	prefs.UserID = sess.UserID
	prefs.Theme = r.PostForm.Get("theme")
	prefs.Density = r.PostForm.Get("density")
	prefs.Language = r.PostForm.Get("language")
	prefs.Landing = r.PostForm.Get("landing")
	prefs.TableRows = rows
	if r.PostForm.Get("columns_present") == "1" {
		prefs.MachineHiddenColumns = hiddenFromSelected(r.PostForm["machine_columns"], machineOptionalColumns)
		prefs.JobHiddenColumns = hiddenFromSelected(r.PostForm["job_columns"], jobOptionalColumns)
	}
	if r.PostForm.Get("dash_order_present") == "1" {
		order, ok := dashboardOrderFromForm(r)
		if !ok {
			s.redirect(w, r, "/preferences", map[string][]string{"err": {"preferences_invalid"}})
			return
		}
		prefs.DashboardOrder = order
	}
	prefs = normalizeUserPreferences(prefs)
	if err := s.store.SaveUserPreferences(ctx, prefs, time.Now().UTC()); err != nil {
		http.Error(w, "could not save preferences", http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, "/preferences", map[string][]string{"ok": {"preferences_saved"}})
}

func (s *Server) handlePreferencesColumns(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	prefs, err := s.store.GetUserPreferences(ctx, sess.UserID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not load preferences")
		return
	}
	switch strings.TrimSpace(r.PostForm.Get("table")) {
	case "machines":
		prefs.MachineHiddenColumns = normalizeHiddenColumns(r.PostForm.Get("hidden_columns"), machineOptionalColumns)
	case "jobs":
		prefs.JobHiddenColumns = normalizeHiddenColumns(r.PostForm.Get("hidden_columns"), jobOptionalColumns)
	default:
		writeJSONError(w, http.StatusBadRequest, "unknown table")
		return
	}
	if err := s.store.SaveUserPreferences(ctx, prefs, time.Now().UTC()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not save preferences")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handlePreferencesTheme(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	theme := strings.ToLower(strings.TrimSpace(r.PostForm.Get("theme")))
	if theme != "system" && theme != "light" && theme != "dark" {
		writeJSONError(w, http.StatusBadRequest, "invalid theme")
		return
	}
	prefs, err := s.store.GetUserPreferences(ctx, sess.UserID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not load preferences")
		return
	}
	prefs.Theme = theme
	if err := s.store.SaveUserPreferences(ctx, prefs, time.Now().UTC()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not save preferences")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "theme": theme})
}

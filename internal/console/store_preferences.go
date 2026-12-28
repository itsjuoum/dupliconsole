package console

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

type UserPreferences struct {
	UserID               int64
	Theme                string
	Density              string
	Language             string
	Landing              string
	TableRows            int
	MachineHiddenColumns string
	JobHiddenColumns     string
	DashboardOrder       string
	UpdatedAt            time.Time
}

var machineOptionalColumns = []string{"tags", "status", "last-online", "last-backup", "restore", "source", "destination", "version"}
var jobOptionalColumns = []string{"status", "backup", "machine", "started", "duration", "storage", "uploaded", "warnings", "result"}
var defaultDashboardSections = []string{"summary", "totals", "chart", "live", "fleet", "recent"}

var columnLabels = map[string]string{
	"tags": "Tags", "status": "Status", "last-online": "Last online", "last-backup": "Last backup",
	"restore": "Restore test", "source": "Source", "destination": "Destination", "version": "Version",
	"backup": "Backup job", "machine": "Machine", "started": "Started", "duration": "Duration",
	"storage": "Storage", "uploaded": "Uploaded", "warnings": "Warn / err", "result": "Result",
}

var dashboardSectionLabels = map[string]string{
	"summary": "Fleet summary cards",
	"totals":  "Fleet totals cards",
	"chart":   "Backup operations charts",
	"live":    "Active jobs and pending approvals",
	"fleet":   "Machines and recent activity",
	"recent":  "Recent backup runs table",
}

func defaultUserPreferences(userID int64) UserPreferences {
	return UserPreferences{
		UserID: userID, Theme: "system", Density: "comfortable", Language: "en", Landing: "dashboard", TableRows: 200,
		DashboardOrder: strings.Join(defaultDashboardSections, ","),
	}
}

func normalizeHiddenColumns(raw string, valid []string) string {
	wanted := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		key := strings.ToLower(strings.TrimSpace(part))
		if key != "" {
			wanted[key] = true
		}
	}
	var out []string
	for _, key := range valid {
		if wanted[key] {
			out = append(out, key)
		}
	}
	return strings.Join(out, ",")
}

func hiddenColumnList(raw string, valid []string) []string {
	normalized := normalizeHiddenColumns(raw, valid)
	if normalized == "" {
		return nil
	}
	return strings.Split(normalized, ",")
}

func normalizeDashboardOrder(raw string) string {
	valid := map[string]bool{}
	for _, key := range defaultDashboardSections {
		valid[key] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		key := strings.ToLower(strings.TrimSpace(part))
		if !valid[key] || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	for _, key := range defaultDashboardSections {
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return strings.Join(out, ",")
}

func dashboardSections(raw string) []string {
	normalized := normalizeDashboardOrder(raw)
	if normalized == "" {
		return append([]string{}, defaultDashboardSections...)
	}
	return strings.Split(normalized, ",")
}

func normalizeUserPreferences(p UserPreferences) UserPreferences {
	theme := strings.ToLower(strings.TrimSpace(p.Theme))
	if theme != "system" && theme != "light" && theme != "dark" {
		theme = "system"
	}
	density := strings.ToLower(strings.TrimSpace(p.Density))
	if density != "comfortable" && density != "compact" {
		density = "comfortable"
	}
	language := strings.TrimSpace(p.Language)
	if strings.EqualFold(language, "pt-br") || strings.EqualFold(language, "pt-pt") {
		language = "pt-PT"
	} else if strings.EqualFold(language, "zh-cn") {
		language = "zh-CN"
	} else {
		language = strings.ToLower(language)
	}
	if !supportedLocale(language) {
		language = "en"
	}
	landing := strings.ToLower(strings.TrimSpace(p.Landing))
	switch landing {
	case "dashboard", "machines", "jobs", "alerts", "events", "cases":
	default:
		landing = "dashboard"
	}
	rows := p.TableRows
	switch rows {
	case 10, 25, 50, 100, 200:
	default:
		rows = 200
	}
	p.MachineHiddenColumns = normalizeHiddenColumns(p.MachineHiddenColumns, machineOptionalColumns)
	p.JobHiddenColumns = normalizeHiddenColumns(p.JobHiddenColumns, jobOptionalColumns)
	p.DashboardOrder = normalizeDashboardOrder(p.DashboardOrder)
	p.Theme, p.Density, p.Language, p.Landing, p.TableRows = theme, density, language, landing, rows
	return p
}

func landingPath(landing string) string {
	switch strings.ToLower(strings.TrimSpace(landing)) {
	case "machines":
		return "/machines"
	case "jobs":
		return "/jobs"
	case "alerts":
		return "/alerts"
	case "events":
		return "/events"
	case "cases":
		return "/cases"
	default:
		return "/"
	}
}

func (s *Store) GetUserPreferences(ctx context.Context, userID int64) (UserPreferences, error) {
	prefs := defaultUserPreferences(userID)
	var updated string
	err := s.db.QueryRowContext(ctx, `SELECT theme, density, language, landing, table_rows, machine_hidden_columns, job_hidden_columns, dashboard_order, updated_at FROM user_preferences WHERE user_id = ?`, userID).
		Scan(&prefs.Theme, &prefs.Density, &prefs.Language, &prefs.Landing, &prefs.TableRows, &prefs.MachineHiddenColumns, &prefs.JobHiddenColumns, &prefs.DashboardOrder, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return normalizeUserPreferences(prefs), nil
	}
	if err != nil {
		return prefs, err
	}
	prefs.UpdatedAt = parseTime(updated)
	return normalizeUserPreferences(prefs), nil
}

func (s *Store) SaveUserPreferences(ctx context.Context, p UserPreferences, now time.Time) error {
	p = normalizeUserPreferences(p)
	_, err := s.db.ExecContext(ctx, `INSERT INTO user_preferences(user_id, theme, density, language, landing, table_rows, machine_hidden_columns, job_hidden_columns, dashboard_order, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET theme = excluded.theme, density = excluded.density, language = excluded.language,
		landing = excluded.landing, table_rows = excluded.table_rows, machine_hidden_columns = excluded.machine_hidden_columns,
		job_hidden_columns = excluded.job_hidden_columns, dashboard_order = excluded.dashboard_order, updated_at = excluded.updated_at`,
		p.UserID, p.Theme, p.Density, p.Language, p.Landing, p.TableRows, p.MachineHiddenColumns, p.JobHiddenColumns, p.DashboardOrder, nowText(now))
	return err
}

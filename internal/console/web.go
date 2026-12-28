package console

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

//go:embed web/templates/*.html web/static/*
var webFS embed.FS

var pageTemplates = []string{
	"dashboard.html", "machines.html", "machine.html", "claim.html",
	"jobs.html", "job.html", "events.html", "settings.html", "alerts.html", "cases.html", "case.html", "monitoring.html", "logs.html", "users.html", "teams.html", "invite.html", "organizations.html", "preferences.html", "links.html", "configs.html", "config.html",
	"restore_test.html",
	"login.html", "login_2fa.html", "setup.html", "message.html",
}

func loadTemplates() (map[string]*template.Template, error) {
	out := make(map[string]*template.Template, len(pageTemplates))
	for _, page := range pageTemplates {
		t, err := template.New("layout").Funcs(templateFuncs()).ParseFS(webFS, "web/templates/layout.html", "web/templates/icons.html", "web/templates/components.html", "web/templates/"+page)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", page, err)
		}
		out[page] = t
	}
	return out, nil
}

func newStaticHandler() (http.Handler, error) {
	sub, err := fs.Sub(webFS, "web/static")
	if err != nil {
		return nil, err
	}
	files := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".woff2") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	}), nil
}

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"reltime":             relTime,
		"datetime":            dateTime,
		"dateonly":            dateOnly,
		"duration":            durationShort,
		"bytes":               bytesFmt,
		"pct":                 pct100,
		"initial":             initial,
		"join":                strings.Join,
		"clip":                clipRunes,
		"default":             defaultString,
		"lower":               strings.ToLower,
		"categoryTitle":       categoryTitle,
		"webhookTemplateHint": webhookDefaultTemplateHint,
		"sub":                 func(a, b int) int { return a - b },
		"olderVersion":        versionOlder,
		"seq": func(from, to int) []int {
			var out []int
			for i := from; i <= to; i++ {
				out = append(out, i)
			}
			return out
		},
	}
}

func asTimePtr(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, !t.IsZero()
	case *time.Time:
		if t == nil || t.IsZero() {
			return time.Time{}, false
		}
		return *t, true
	}
	return time.Time{}, false
}

func relTime(v any) string {
	t, ok := asTimePtr(v)
	if !ok {
		return "Never"
	}
	d := time.Since(t)
	future := d < 0
	if future {
		d = -d
	}
	var s string
	switch {
	case d < 45*time.Second:
		return "just now"
	case d < 90*time.Second:
		s = "1 min"
	case d < time.Hour:
		s = fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 24*time.Hour:
		s = fmt.Sprintf("%d hr", int(d.Hours()))
	case d < 7*24*time.Hour:
		s = fmt.Sprintf("%d days", int(d.Hours()/24))
	default:
		return t.UTC().Format("2 Jan 2006")
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

func dateTime(v any) string {
	t, ok := asTimePtr(v)
	if !ok {
		return "—"
	}
	return t.UTC().Format("02 Jan 2006, 15:04 UTC")
}

func dateOnly(v any) string {
	t, ok := asTimePtr(v)
	if !ok {
		return "—"
	}
	return t.UTC().Format("02 Jan 2006")
}

func durationShort(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	secs := int(math.Round(d.Seconds()))
	switch {
	case d < time.Second && secs == 0:
		return "<1s"
	case secs < 60:
		return fmt.Sprintf("%ds", secs)
	case secs < 3600:
		return fmt.Sprintf("%dm %ds", secs/60, secs%60)
	case secs < 86400:
		return fmt.Sprintf("%dh %dm", secs/3600, (secs%3600)/60)
	default:
		return fmt.Sprintf("%dd %dh", secs/86400, (secs%86400)/3600)
	}
}

func bytesFmt(n int64) string {
	if n < 0 {
		return "—"
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func pct100(f float64) int {
	if math.IsNaN(f) || f < 0 {
		return 0
	}
	if f > 1 {
		return 100
	}
	return int(math.Round(f * 100))
}

func initial(name string) string {
	for _, r := range strings.TrimSpace(name) {
		return strings.ToUpper(string(r))
	}
	return "?"
}

func defaultString(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func categoryTitle(c string) string {
	if c == "" {
		return "General"
	}
	r, size := utf8.DecodeRuneInString(c)
	return string(unicode.ToUpper(r)) + c[size:]
}

// --- view models (never include tokens, hashes or callback secrets) ---

type basePage struct {
	Title            string
	Nav              string
	Base             string
	CSRFToken        string
	LiveURL          string
	Partial          bool
	Notice           string
	Error            string
	AuthPage         bool
	ConnectedCount   int
	ActiveCount      int
	PendingCount     int
	RunningCount     int
	OpenAlerts       int
	Year             int
	IsAdmin          bool
	Username         string
	Role             string
	LatestVersion    string
	AppVersion       string
	LatestAppVersion string
	AppVersionUpdate bool
	Confidential     bool
	Organizations    []organizationView
	CurrentOrgID     string
	CurrentOrgName   string
	Theme            string
	Density          string
	Language         string
	Landing          string
}

func (p basePage) T(key string) string { return translateText(p.Language, key) }

type organizationView struct {
	ID           string
	Name         string
	ParentID     string
	ParentName   string
	Label        string
	Depth        int
	MachineCount int
	IsRoot       bool
	IsCurrent    bool
	CreatedAt    time.Time
}

type organizationsPage struct {
	basePage
	Organizations []organizationView
}

type messagePage struct {
	basePage
	Heading string
	Message string
}

type loginPage struct {
	basePage
	Next        string
	Username    string
	SSOEnabled  bool
	SSOProvider string
}

type setupPage struct {
	basePage
	Token string
}

type kvPair struct {
	Key   string
	Value string
}

type machineView struct {
	MetaPairs                []kvPair
	ID                       string
	ReportedMachineID        string
	MachineName              string
	DisplayName              string
	Alias                    string
	Notes                    string
	GroupName                string
	OrganizationID           string
	Tags                     []string
	InstallID                string
	Version                  string
	OS                       string
	PackageType              string
	Status                   string
	Connected                bool
	LastError                string
	Metadata                 map[string]string
	CreatedAt                time.Time
	ApprovedAt               time.Time
	LastConnectedAt          *time.Time
	LastSeenAt               *time.Time
	LastDisconnectedAt       *time.Time
	SettingsVersion          int64
	SettingsAckedVersion     *int64
	SettingsAckedAt          *time.Time
	ReportingState           string
	SettingsError            string
	StatusLabel              string
	StatusClass              string
	SettingsClass            string
	SettingsLabel            string
	Href                     string
	SettingsAckedVersionText string
}

type machineBackupState struct {
	Name   string
	Class  string
	Status string
	Title  string
	Href   string
}

type machineRowView struct {
	machineView
	BackupStates     []machineBackupState
	LastBackupAt     *time.Time
	LastBackupClass  string
	SourceBytes      int64
	DestinationBytes int64
	JobCount         int
	Running          *runView
	DuplicatiURL     string
	RestoreLabel     string
	RestoreClass     string
	RestoreOverdue   int
	RestoreLastAt    *time.Time
}

type enrollmentView struct {
	ID          string
	MachineID   string
	MachineName string
	InstallID   string
	Version     string
	OS          string
	PackageType string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

type runView struct {
	Run
	StatusLabel string
	StatusClass string
	ProgressPct int
	Href        string
	MachineHref string
	Duration    string
	IsRunning   bool
}

type eventView struct {
	Event
	LevelClass    string
	CategoryLabel string
	MachineName   string
	MachineHref   string
}

type tokenView struct {
	EnrollmentToken
	Status      string
	StatusClass string
	UsedByName  string
}

type runTableView struct {
	Runs          []runView
	HiddenColumns []string
	Language      string
}

func (v runTableView) T(key string) string { return translateText(v.Language, key) }

type dashboardPage struct {
	basePage
	Running       []runView
	Recent        []runView
	RecentTable   runTableView
	Sections      []string
	Machines      []machineView
	Pending       []enrollmentView
	Events        []eventView
	Runs24h       int
	Success24h    int
	Failed24h     int
	Metrics       metricsView
	RangeDays     int
	ChartURL      string
	TotalJobs     int
	TotalRuns     int
	TotalOverdue  int
	TotalSource   int64
	TotalStorage  int64
	TotalUploaded int64
}

type machinesPage struct {
	basePage
	Pending                 []enrollmentView
	Active                  []machineRowView
	Revoked                 []machineView
	TagFilters              []string
	TagFilterMap            map[string]bool
	AllTags                 []string
	GroupFilter             string
	AllGroups               []string
	Search                  string
	StatusFilters           []string
	StatusFilterMap         map[string]bool
	Sort                    string
	View                    string
	TableURL                string
	CardsURL                string
	ExportCSV               string
	ExportJSON              string
	HiddenMachineColumns    []string
	HiddenMachineColumnsMap map[string]bool
}

type machinePage struct {
	basePage
	Machine          machineView
	Runs             []runView
	RunsTable        runTableView
	Events           []eventView
	Rule             JobRule
	MachineRule      MachineNotifyRule
	RuleSet          bool
	RuleBackupID     string
	RuleBackupName   string
	Connector        *connectorView
	Jobs             []JobOption
	AllJobs          []JobOption
	RemoteEnabled    bool
	RemoteTask       *remoteTaskView
	Metrics          metricsView
	RangeDays        int
	ChartURL         string
	Variables        []machineVariableView
	Configs          []assignableConfigView
	ConfigWarnings   []string
	RestoreTests     []restoreTestJobView
	MergeMachines    []Machine
	OrganizationName string
}

type machineVariableView struct {
	Name       string
	ValueLabel string
	Secret     bool
	UpdatedAt  time.Time
}

type assignableConfigView struct {
	BackupConfig
	Selected bool
	Missing  string
}

type backupConfigView struct {
	ID                   int64
	Name                 string
	Description          string
	TargetURL            string
	Destination          string
	SourcesText          string
	FiltersText          string
	SettingsText         string
	RetentionMode        string
	RetentionDays        string
	RetentionCount       string
	RetentionPolicy      string
	AdvancedSettingsText string
	ScheduleTime         string
	ScheduleRepeat       string
	ScheduleRule         string
	ScheduleSummary      string
	Status               string
	StatusClass          string
	AutoPassphrase       bool
	HasManualKey         bool
	UpdatedAt            time.Time
	AssignedCount        int
	MissingCount         int
	CanArchive           bool
}

type configsPage struct {
	basePage
	Configs     []backupConfigView
	NewKey      string
	NewKeyLabel string
	ShowDrafts  bool
	Search      string
	DraftCount  int
}

type configPage struct {
	basePage
	Config           backupConfigView
	IsNew            bool
	SelectedMachines map[string]bool
	Machines         []Machine
	Links            []EnrollmentToken
}

type remoteTaskView struct {
	TaskID     int64
	BackupID   string
	BackupName string
	StartedAt  time.Time
}

type connectorView struct {
	MachineID       string
	MachineName     string
	URL             string
	Host            string
	AllowSelfSigned bool
	AllowHTTP       bool
	LastCollectAt   *time.Time
	LastError       string
}

type apiKeyView struct {
	ID            int64
	Label         string
	Prefix        string
	Scope         string
	AccessSummary string
	CreatedAt     time.Time
	LastUsedAt    *time.Time
	RevokedAt     *time.Time
	ExpiresAt     *time.Time
	Status        string
	StatusClass   string
}

type alertView struct {
	Alert
	SeverityClass string
	StatusClass   string
	KindLabel     string
}

type alertPage struct {
	basePage
	Alerts         []alertView
	Deliveries     []AlertDelivery
	ShowResolved   bool
	OpenCount      int
	Acknowledged   int
	Policies       []restorePolicyView
	EditPolicy     *restorePolicyView
	PolicyMachines []Machine
	PolicyBackups  []policyBackupOption
}

type casesPage struct {
	basePage
	Cases         []caseView
	Filter        string
	Enabled       bool
	OpenCount     int
	ResolvedCount int
}

type caseView struct {
	AlertCase
	ProblemLabel  string
	SeverityClass string
	StatusLabel   string
	StatusClass   string
}

type caseEventView struct {
	AlertCaseEvent
	KindLabel   string
	KindClass   string
	SourceLabel string
}

type casePage struct {
	basePage
	Case   caseView
	Events []caseEventView
	Alerts []alertView
}

type logsPage struct {
	basePage
	Entries    []logEntryView
	Query      string
	Level      string
	ExportCSV  string
	ExportJSON string
}

type logEntryView struct {
	LogEntry
	LevelClass string
}

type monitoringPage struct {
	basePage
	Profiles         []monitoringProfileView
	EditProfile      *monitoringProfileView
	Machines         []Machine
	Backups          []policyBackupOption
	Preview          *monitoringPreviewView
	PreviewKind      string
	PreviewLearning  int
	PreviewThreshold int
	PreviewTolerance int
	PreviewBackup    string
}

type monitoringProfileView struct {
	MonitoringProfile
	KindLabel        string
	FilterSummary    string
	ActionSummary    string
	SelectedMachines map[string]bool
	SelectedBackups  map[string]bool
}

type monitoringPreviewView struct {
	Kind         string
	Title        string
	Subtitle     string
	Summary      string
	Band         string
	ExpectedLine string
	MeasuredLine string
	Points       []monitoringPreviewPoint
	HasData      bool
	ShowSlow     bool
	SlowLine     string
	SlowLimitY   int
	SlowPoints   []chartPoint
}

type monitoringPreviewPoint struct {
	X, Y        int
	ExpectedY   int
	LowY, HighY int
	Label       string
	Measured    string
	Expected    string
	Range       string
	Verdict     string
	Tooltip     string
	Flagged     bool
	Learning    bool
	NewLevel    bool
}

type restorePolicyView struct {
	RestoreTestPolicy
	IntervalValue    int
	IntervalUnit     string
	FrequencyValue   int
	FrequencyUnit    string
	IntervalSummary  string
	FrequencySummary string
	FilterSummary    string
	ActionSummary    string
	SelectedMachines map[string]bool
	SelectedBackups  map[string]bool
}

type policyBackupOption struct {
	Key   string
	Label string
}

type restoreIssueView struct {
	Path     string
	Reason   string
	Expected string
	Actual   string
}

type restoreTestView struct {
	RestoreTest
	StatusLabel string
	StatusClass string
	Issues      []restoreIssueView
	SourceDiffs []restoreIssueView
	Duration    string
}

type restoreTestJobView struct {
	BackupID    string
	BackupName  string
	PolicyName  string
	HasPolicy   bool
	HasTest     bool
	TestID      string
	TestAt      *time.Time
	StatusLabel string
	StatusClass string
	DueAt       *time.Time
	Overdue     bool
	LastPassAt  *time.Time
}

type linkView struct {
	EnrollmentToken
	URL         string
	ModeLabel   string
	UsesLabel   string
	Status      string
	StatusClass string
	CanRevoke   bool
	ConfigNames string
	ConfigIDs   map[int64]bool
}

type linksPage struct {
	basePage
	Links        []linkView
	NewLinkURL   string
	NewLinkLabel string
	Configs      []BackupConfig
}

type userAdminView struct {
	User
	IsSelf          bool
	IsAdminRole     bool
	Status          string
	StatusClass     string
	GrantedGroups   map[string]bool
	GrantedMachines map[string]bool
	GrantedBackups  map[string]bool
	GrantSummary    string
	Teams           []string
}

type invitationView struct {
	ID           int64
	Email        string
	Username     string
	Role         string
	TokenPrefix  string
	Status       string
	StatusClass  string
	GrantSummary string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	AcceptedAt   *time.Time
	RevokedAt    *time.Time
}

type usersPage struct {
	basePage
	Users          []userAdminView
	Groups         []string
	Machines       []Machine
	Teams          []Team
	BackupOptions  []backupGrantOption
	Invitations    []invitationView
	NewInviteURL   string
	NewInviteLabel string
}

type invitePage struct {
	basePage
	Invite   Invitation
	Username string
	Token    string
}

type notificationView struct {
	NotificationSettings
	NtfyTokenSaved     bool
	WebhookSecretSaved bool
	NtfyPaused         bool
	EmailPaused        bool
	EventKeys          []string
}

type claimPage struct {
	basePage
	Enrollment *enrollmentView
	Status     string
	Missing    bool
	CanAct     bool
}

type jobsPage struct {
	basePage
	Runs          []runView
	RunsTable     runTableView
	Machines      []machineView
	StatusFilter  string
	MachineFilter string
	GroupFilter   string
	AllGroups     []string
	Search        string
	Sort          string
	Filtered      bool
	View          string
	TableURL      string
	CardsURL      string
	ExportCSV     string
	ExportJSON    string
}

type jobPage struct {
	basePage
	Run           runView
	Rule          JobRule
	RuleSet       bool
	RestoreStatus *restoreTestJobView
	RestoreTests  []restoreTestView
	Metrics       metricsView
	RangeDays     int
	ChartURL      string
}

type restoreTestPage struct {
	basePage
	Test restoreTestView
}

type eventsPage struct {
	basePage
	Events        []eventView
	LevelFilter   string
	CatFilter     string
	MachineFilter string
	Search        string
	Machines      []machineView
	Filtered      bool
	ExportCSV     string
	ExportJSON    string
}

type settingsPage struct {
	basePage
	Tokens             []tokenView
	NewTokenURL        string
	NewTokenLabel      string
	RetentionDays      int
	DashboardAllowlist string
	APIAllowlist       string
	Notify             notificationView
	Webhooks           []webhookView
	Connectors         []connectorView
	APIKeys            []apiKeyView
	IntegrationKeys    []apiKeyView
	NewAPIKey          string
	NewAPIKeyLabel     string
	NewWebhookSecret   string
	NewWebhookLabel    string
	GroupNotify        []groupNotifyView
	Summary            summarySettingsView
	APIKeyMachines     []Machine
	APIKeyGroups       []string
	RestorePending     bool
	NtfySubscribeURL   string
	NtfyQRURL          string
	Version            versionSettingsView
	ConsoleVersion     consoleVersionView
	SSO                ssoSettingsView
	PSA                psaSettingsView
}

type summarySettingsView struct {
	Enabled        bool
	Hour           int
	Recipients     string
	Subject        string
	Body           string
	LastSent       string
	OrganizationID string
	Organizations  []organizationView
}

type groupNotifyView struct {
	GroupName   string
	NotifyLevel string
	EmailTo     string
	NtfyTopic   string
}

func (s *Server) newBasePage(r *http.Request, title, nav string, live bool) basePage {
	now := time.Now().UTC()
	p := basePage{
		Title: title, Nav: nav, Base: s.cfg.ExternalBase(r), Year: now.Year(), AppVersion: AppVersion,
		Partial: r.URL.Query().Get("partial") == "1",
		Theme:   "system", Density: "comfortable", Language: "en", Landing: "dashboard",
	}
	p.Notice, p.Error = flashFromQuery(r)
	p.LatestVersion = s.stringSetting(r.Context(), "version.latest")
	if sess, ok := r.Context().Value(sessionCtxKey).(Session); ok {
		p.CSRFToken = sess.CSRF
		p.IsAdmin = sess.IsAdmin()
		p.Username = sess.Username
		p.Role = sess.Role
		if prefs, err := s.store.GetUserPreferences(r.Context(), sess.UserID); err == nil {
			p.Theme, p.Density, p.Language, p.Landing = prefs.Theme, prefs.Density, prefs.Language, prefs.Landing
		}
	}
	p.Title = translatePageTitle(p.Language, title)
	if live {
		q := r.URL.Query()
		q.Del("ok")
		q.Del("err")
		q.Set("partial", "1")
		p.LiveURL = s.cfg.PublicURL(r, r.URL.Path) + "?" + q.Encode()
	}
	if !p.AuthPage {
		s.fillShell(r, &p)
	}
	return p
}

func (s *Server) fillShell(r *http.Request, p *basePage) {
	ctx := r.Context()
	p.Confidential = s.boolSetting(ctx, "security.confidential")
	p.LatestAppVersion = strings.TrimSpace(s.stringSetting(ctx, "console_version.latest"))
	p.AppVersionUpdate = versionOlder(p.AppVersion, p.LatestAppVersion)
	viewer := viewerFromCtx(r)
	all, _ := s.store.ListMachines(ctx)
	machines := filterMachinesForViewer(all, viewer)
	if orgs, err := s.store.ListOrganizations(ctx); err == nil {
		counts := map[string]int{}
		for _, m := range all {
			counts[machineOrganizationID(m)]++
		}
		currentID := viewer.OrganizationID
		if currentID == "" {
			currentID = DefaultOrganizationID
		}
		p.CurrentOrgID = currentID
		p.Organizations = buildOrganizationViews(orgs, counts, currentID)
		for _, o := range p.Organizations {
			if o.ID == currentID {
				p.CurrentOrgName = o.Name
			}
		}
	}
	now := time.Now().UTC()
	pendingCount := 0
	if viewer.IsAdmin() {
		if viewer.InRootOrganization() {
			if pending, err := s.store.PendingEnrollments(ctx, now); err == nil {
				pendingCount = len(pending)
			}
		}
	}
	connected := s.hub.ConnectedIDs()
	p.ConnectedCount, p.PendingCount, p.RunningCount, p.OpenAlerts = 0, pendingCount, 0, 0
	for _, m := range machines {
		if m.Status == StatusActive {
			p.ActiveCount++
			if connected[m.ID] {
				p.ConnectedCount++
			}
		}
	}
	if viewer.Unrestricted() {
		if summary, err := s.store.RunSummary(ctx, now); err == nil {
			p.RunningCount = summary.Running
		}
		if open, _, err := s.store.AlertCounts(ctx); err == nil {
			p.OpenAlerts = open
		}
		return
	}
	ids := machineIDsFromSet(machineIDSet(machines))
	if len(ids) == 0 {
		return
	}
	if summary, err := s.scopedRunSummary(ctx, viewer, now, ids); err == nil {
		p.RunningCount = summary.Running
	}
	if alerts, err := s.store.ListAlerts(ctx, AlertFilter{MachineIDs: ids, Limit: 500}); err == nil {
		alerts = filterAlertsForViewer(alerts, viewer)
		p.OpenAlerts = len(alerts)
	}
}

func toMachineView(m Machine, connected bool, base string) machineView {
	v := machineView{
		ID: m.ID, ReportedMachineID: m.ReportedMachineID, MachineName: m.MachineName, DisplayName: m.DisplayName(),
		Alias: m.Alias, Notes: m.Notes, GroupName: m.GroupName, OrganizationID: machineOrganizationID(m), Tags: m.Tags, InstallID: m.InstallID,
		Version: m.Version, OS: m.OS, PackageType: m.PackageType, Status: m.Status, Connected: connected,
		LastError: m.LastError, Metadata: m.Metadata, CreatedAt: m.CreatedAt, ApprovedAt: m.ApprovedAt,
		LastConnectedAt: m.LastConnectedAt, LastSeenAt: m.LastSeenAt, LastDisconnectedAt: m.LastDisconnectedAt,
		SettingsVersion: m.SettingsVersion, SettingsAckedVersion: m.SettingsAckedVersion, SettingsAckedAt: m.SettingsAckedAt,
		ReportingState: m.ReportingState, SettingsError: m.SettingsError, Href: base + "/machines/" + m.ID,
	}
	if m.SettingsAckedVersion != nil {
		v.SettingsAckedVersionText = fmt.Sprintf("%d", *m.SettingsAckedVersion)
	}
	if len(m.Metadata) > 0 {
		keys := make([]string, 0, len(m.Metadata))
		for k := range m.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v.MetaPairs = append(v.MetaPairs, kvPair{Key: k, Value: m.Metadata[k]})
		}
	}
	switch {
	case m.Status == StatusRevoked:
		v.StatusLabel, v.StatusClass = "Revoked", "revoked"
	case m.Metadata["source"] == "duplicati-api":
		v.StatusLabel, v.StatusClass = "Direct API", "info"
	case connected:
		v.StatusLabel, v.StatusClass = "Online", "online"
	default:
		v.StatusLabel, v.StatusClass = "Offline", "offline"
	}
	switch {
	case m.Status != StatusActive:
		v.SettingsClass, v.SettingsLabel = "muted", "Not syncing"
	case m.ReportingState == "paused":
		v.SettingsClass, v.SettingsLabel = "warning", "Reporting paused"
	case m.SettingsError != "":
		v.SettingsClass, v.SettingsLabel = "failed", "Settings rejected"
	case m.SettingsVersion > 0 && m.SettingsAckedVersion != nil && *m.SettingsAckedVersion >= m.SettingsVersion:
		v.SettingsClass, v.SettingsLabel = "success", "Settings synced"
	case m.SettingsVersion > 0:
		v.SettingsClass, v.SettingsLabel = "warning", "Awaiting acknowledgement"
	default:
		v.SettingsClass, v.SettingsLabel = "warning", "Not sent yet"
	}
	return v
}

func toMachineRowView(m Machine, connected bool, runs []Run, base, duplicatiURL string) machineRowView {
	v := machineRowView{machineView: toMachineView(m, connected, base), DuplicatiURL: duplicatiURL, JobCount: len(runs)}
	now := time.Now().UTC()
	var last time.Time
	for i := range runs {
		r := runs[i]
		rv := toRunView(r, base)
		name := defaultString(r.BackupName, r.BackupID)
		v.BackupStates = append(v.BackupStates, machineBackupState{
			Name: name, Class: rv.StatusClass, Status: rv.StatusLabel, Href: rv.Href,
			Title: fmt.Sprintf("%s · %s · %s", name, rv.StatusLabel, relTime(r.StartedAt)),
		})
		v.SourceBytes += r.BytesTotal
		v.DestinationBytes += r.StorageBytes
		if r.Status == RunRunning && v.Running == nil {
			copy := rv
			v.Running = &copy
			continue
		}
		if r.Status == RunRunning {
			continue
		}
		end := r.StartedAt
		if r.EndedAt != nil {
			end = *r.EndedAt
		} else if !r.UpdatedAt.IsZero() {
			end = r.UpdatedAt
		}
		if end.After(last) {
			last = end
		}
	}
	if !last.IsZero() {
		v.LastBackupAt = &last
		age := now.Sub(last)
		switch {
		case age > 30*24*time.Hour:
			v.LastBackupClass = "stale-30"
		case age > 7*24*time.Hour:
			v.LastBackupClass = "stale-7"
		}
	}
	return v
}

func toEnrollmentView(e Enrollment) enrollmentView {
	return enrollmentView{
		ID: e.ID, MachineID: e.MachineID, MachineName: e.MachineName, InstallID: e.InstallID,
		Version: e.Version, OS: e.OS, PackageType: e.PackageType, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt,
	}
}

func toRunView(r Run, base string) runView {
	v := runView{
		Run: r, Href: base + "/jobs/" + r.ID, MachineHref: base + "/machines/" + r.MachineID,
		ProgressPct: pct100(r.Progress), Duration: durationShort(r.Duration()), IsRunning: r.Status == RunRunning,
	}
	switch r.Status {
	case RunSuccess:
		v.StatusLabel, v.StatusClass = "Success", "success"
	case RunWarning:
		v.StatusLabel, v.StatusClass = "Warnings", "warning"
	case RunFailed:
		v.StatusLabel, v.StatusClass = "Failed", "failed"
	case RunInterrupted:
		v.StatusLabel, v.StatusClass = "Interrupted", "interrupted"
	default:
		v.StatusLabel, v.StatusClass = "Running", "running"
	}
	return v
}

func toEventView(e Event, machineNames map[string]string, base string) eventView {
	v := eventView{Event: e, LevelClass: "info", CategoryLabel: categoryTitle(e.Category)}
	switch e.Level {
	case "warning":
		v.LevelClass = "warning"
	case "error":
		v.LevelClass = "failed"
	}
	if name, ok := machineNames[e.MachineID]; ok {
		v.MachineName = name
		v.MachineHref = base + "/machines/" + e.MachineID
	}
	return v
}

func machineNameMap(machines []Machine) map[string]string {
	out := make(map[string]string, len(machines))
	for _, m := range machines {
		out[m.ID] = m.DisplayName()
	}
	return out
}

func (s *Server) pageLoadError(w http.ResponseWriter, r *http.Request, op string, err error) {
	s.log.Error("page data load failed", "op", op, "err", err)
	s.renderMessage(w, r, http.StatusInternalServerError, "Console error", "Could not load this page",
		"The console could not read its data. Check the service logs and try again.")
}

func (s *Server) apiLoadError(w http.ResponseWriter, op string, err error) {
	s.log.Error("API data load failed", "op", op, "err", err)
	writeJSONError(w, http.StatusInternalServerError, "could not load data")
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, data any) {
	s.renderStatus(w, r, http.StatusOK, page, data)
}

func (s *Server) renderStatus(w http.ResponseWriter, r *http.Request, status int, page string, data any) {
	t, ok := s.templates[page]
	if !ok {
		http.Error(w, "template missing", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		s.log.Error("render page", "page", page, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

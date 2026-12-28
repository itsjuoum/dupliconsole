package console

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "dupliconsole_session"
	sessionLifetime   = 7 * 24 * time.Hour
)

type ctxKey int

const (
	sessionCtxKey ctxKey = 1
	viewerCtxKey  ctxKey = 2
)

// Viewer is the authenticated scope for a request. API keys are read-all.
type Viewer struct {
	UserID           int64
	Username         string
	Role             string
	All              bool
	MachineIDs       map[string]bool
	Groups           map[string]bool
	OrganizationID   string
	OrganizationIDs  map[string]bool
	FullMachineIDs   map[string]bool
	BackupMachineIDs map[string]bool
	Backups          map[string]bool
	MachineOrgs      map[string]string
}

func (v Viewer) IsAdmin() bool { return v.Role == RoleAdmin }

func (v Viewer) Unrestricted() bool { return v.All && len(v.OrganizationIDs) == 0 }

func (v Viewer) Restricted() bool { return !v.Unrestricted() }

func (v Viewer) InRootOrganization() bool {
	return v.OrganizationID == "" || v.OrganizationID == DefaultOrganizationID
}

func machineOrganizationID(m Machine) string {
	if strings.TrimSpace(m.OrganizationID) == "" {
		return DefaultOrganizationID
	}
	return m.OrganizationID
}

func (v Viewer) Allows(m Machine) bool {
	if len(v.OrganizationIDs) > 0 && !v.OrganizationIDs[machineOrganizationID(m)] {
		return false
	}
	if v.All {
		return true
	}
	if v.MachineIDs[m.ID] || (m.GroupName != "" && v.Groups[m.GroupName]) || v.BackupMachineIDs[m.ID] {
		return true
	}
	return false
}

func (v Viewer) AllowsBackupID(machineID, backupID string) bool {
	if len(v.OrganizationIDs) > 0 && !v.OrganizationIDs[v.MachineOrgs[machineID]] {
		return false
	}
	if v.All {
		return true
	}
	if v.FullMachineIDs[machineID] {
		return true
	}
	return v.Backups[backupGrantKey(machineID, backupID)]
}

func (v Viewer) AllowsMachineEvents(machineID string) bool {
	if len(v.OrganizationIDs) > 0 && !v.OrganizationIDs[v.MachineOrgs[machineID]] {
		return false
	}
	if v.All {
		return true
	}
	return v.FullMachineIDs[machineID]
}

const orgCookieName = "dupliconsole-org"

func viewerFromCtx(r *http.Request) Viewer {
	v, _ := r.Context().Value(viewerCtxKey).(Viewer)
	return v
}

func hasAdminSession(r *http.Request) bool {
	sess, ok := r.Context().Value(sessionCtxKey).(Session)
	return ok && sess.IsAdmin()
}

// Server wires the store, protocol hub, admin UI and JSON API together.
type Server struct {
	cfg                   Config
	store                 *Store
	keys                  *KeyManager
	signer                *TokenSigner
	hub                   *Hub
	log                   *slog.Logger
	setupToken            string // plaintext only while no administrator exists
	templates             map[string]*template.Template
	staticFS              http.Handler
	mux                   *http.ServeMux
	broker                *Broker
	limiter               *loginLimiter
	registerLimiter       *windowLimiter
	claimLimiter          *windowLimiter
	setupMu               sync.Mutex
	revealMu              sync.Mutex
	reveals               map[string]revealEntry
	deliveryMu            sync.Mutex
	delivering            map[int64]bool
	maintMu               sync.Mutex
	outboundMu            sync.Mutex
	apiKeyMu              sync.Mutex
	apiKeyLimiters        map[int64]*windowLimiter
	logBuffer             *LogBuffer
	ssoMu                 sync.Mutex
	ssoStates             map[string]ssoLoginState
	twoFAMu               sync.Mutex
	twoFAStates           map[string]twoFAState
	webauthnRegMu         sync.Mutex
	webauthnRegistrations map[int64]webauthnRegistration
	done                  chan struct{}
	closeOnce             sync.Once
}

type revealEntry struct {
	URL     string
	Label   string
	Expires time.Time
}

// NewServer initializes persistence-backed secrets and routes.
func NewServer(ctx context.Context, cfg Config, store *Store, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	tokenSecret, err := store.EnsureSecret(ctx, "token_secret")
	if err != nil {
		return nil, err
	}
	keys := NewKeyManager(store)
	if _, err := keys.EnsureActive(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	tmpl, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	static, err := newStaticHandler()
	if err != nil {
		return nil, err
	}
	logBuffer := NewLogBuffer(1000)
	serverLog := slog.New(newBufferedLogHandler(log.Handler(), logBuffer))
	s := &Server{
		cfg: cfg, store: store, keys: keys, signer: NewTokenSigner(tokenSecret), log: serverLog,
		logBuffer: logBuffer,
		templates: tmpl, staticFS: static, mux: http.NewServeMux(),
		broker: NewBroker(), limiter: newLoginLimiter(),
		registerLimiter: newWindowLimiter(30, 10*time.Minute),
		claimLimiter:    newWindowLimiter(360, time.Minute),
		reveals:         map[string]revealEntry{}, twoFAStates: map[string]twoFAState{},
		done: make(chan struct{}),
	}
	s.hub = NewHub(store, keys, s.signer, cfg, serverLog, s.broker.Publish)
	if err := s.migrateLegacyWebhooks(ctx); err != nil {
		s.log.Warn("migrate legacy webhooks", "err", err)
	}

	hasAdmin, err := store.HasAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if !hasAdmin {
		token := newSessionToken()
		if err := store.SetSetting(ctx, "setup_token_hash", sha256Hex(token)); err != nil {
			return nil, err
		}
		s.setupToken = token
	} else {
		_ = store.DeleteSetting(ctx, "setup_token_hash")
	}
	s.routes()
	return s, nil
}

// SetupURL returns the first-run setup URL and token, or empty strings once an
// administrator exists.
func (s *Server) SetupURL() (setupURL, token string) {
	if s.setupToken == "" {
		return "", ""
	}
	base := s.cfg.BaseURL
	if base == "" {
		addr := s.cfg.Addr
		if strings.HasPrefix(addr, ":") {
			addr = "localhost" + addr
		}
		scheme := "http"
		if s.cfg.UsesTLS() {
			scheme = "https"
		}
		base = scheme + "://" + addr
	}
	return base + "/setup?token=" + url.QueryEscape(s.setupToken), s.setupToken
}

// Close ends live streams and closes every agent connection. It is called
// before the HTTP server drains so long-lived SSE and WebSocket requests do
// not hold shutdown open.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.hub.CloseAll("server shutting down")
	})
}

// Maintain runs local state maintenance under maintMu, then sends queued
// network work outside that lock so a slow receiver cannot stall alert checks.
func (s *Server) Maintain(ctx context.Context, now time.Time) {
	s.maintMu.Lock()
	if _, err := s.keys.EnsureActive(ctx, now); err != nil {
		s.log.Warn("key maintenance failed", "err", err)
	}
	if err := s.store.Prune(ctx, now, s.retentionDays(ctx)); err != nil {
		s.log.Warn("history pruning failed", "err", err)
	}
	s.checkOverdueAlerts(ctx, now)
	s.checkMonitoringAlerts(ctx, now)
	s.checkMonitoringProfiles(ctx, now)
	s.checkRestoreTestPolicies(ctx, now)
	s.checkMachineAlerts(ctx, now)
	if err := s.store.ExpireCases(ctx, now); err != nil {
		s.log.Warn("expire alert cases", "err", err)
	}
	s.syncAlertNotifications(ctx, now)
	s.syncCaseEventNotifications(ctx, now)
	s.syncPSACaseEvents(ctx, now)
	s.maintMu.Unlock()

	if !s.outboundMu.TryLock() {
		return
	}
	defer s.outboundMu.Unlock()
	s.processDeliveries(ctx, now.UTC())
	s.processPSATicketEvents(ctx, now.UTC())
	if err := s.sendDailySummary(ctx, now, false); err != nil {
		s.log.Warn("daily summary email", "err", err)
	}
	s.maybeRefreshVersionChannel(ctx, now)
	s.maybeRefreshConsoleVersion(ctx, now)
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.handleHealth)
	m.HandleFunc("GET /robots.txt", s.handleRobots)

	m.Handle("GET /static/", http.StripPrefix("/static/", s.staticFS))

	// Duplicati remote-control protocol
	m.HandleFunc("POST /remotecontrol/register", s.handleRegister)
	m.HandleFunc("POST /remotecontrol/claim/{secret}", s.handleClaimStatus)
	m.HandleFunc("GET /remotecontrol/certificates", s.handleCertificates)
	m.HandleFunc("GET /remotecontrol/ws", s.hub.HandleWebSocket)
	m.HandleFunc("POST /remotecontrol/report/{machine}/{secret}", s.handleReportCallback)
	m.HandleFunc("POST /remotecontrol/activity/{machine}/{secret}", s.handleActivityCallback)

	// First-run, login and logout
	m.HandleFunc("GET /setup", s.handleSetupGet)
	m.HandleFunc("POST /setup", s.handleSetupPost)
	m.HandleFunc("GET /login", s.handleLoginGet)
	m.HandleFunc("POST /login", s.handleLoginPost)
	m.HandleFunc("GET /login/2fa", s.handleTwoFactorGet)
	m.HandleFunc("POST /login/2fa", s.handleTwoFactorPost)
	m.HandleFunc("POST /login/2fa/cancel", s.handleTwoFactorCancel)
	m.HandleFunc("POST /login/2fa/webauthn/begin", s.handleTwoFactorWebAuthnBegin)
	m.HandleFunc("POST /login/2fa/webauthn/finish", s.handleTwoFactorWebAuthnFinish)
	m.HandleFunc("GET /sso/start", s.handleSSOStart)
	m.HandleFunc("GET /sso/callback", s.handleSSOCallback)
	m.HandleFunc("POST /logout", s.authPost(s.handleLogout))
	m.HandleFunc("GET /preferences", s.requireAuth(s.handlePreferences))
	m.HandleFunc("POST /preferences", s.authPost(s.handlePreferencesSave))
	m.HandleFunc("POST /preferences/theme", s.authPost(s.handlePreferencesTheme))
	m.HandleFunc("POST /preferences/columns", s.authPost(s.handlePreferencesColumns))
	m.HandleFunc("GET /preferences/2fa/totp-qr.png", s.requireAuth(s.handleTOTPQR))
	m.HandleFunc("POST /preferences/2fa/totp/begin", s.authPost(s.handleTOTPBegin))
	m.HandleFunc("POST /preferences/2fa/totp/confirm", s.authPost(s.handleTOTPConfirm))
	m.HandleFunc("POST /preferences/2fa/totp/disable", s.authPost(s.handleTOTPDisable))
	m.HandleFunc("POST /preferences/webauthn/register/begin", s.authJSONPost(s.handleWebAuthnRegisterBegin))
	m.HandleFunc("POST /preferences/webauthn/register/finish", s.authJSONPost(s.handleWebAuthnRegisterFinish))
	m.HandleFunc("POST /preferences/webauthn/delete", s.authPost(s.handleWebAuthnDelete))
	m.HandleFunc("POST /preferences/password", s.authPost(s.handleChangePassword))

	// Admin UI
	m.HandleFunc("GET /{$}", s.requireAuth(s.handleDashboard))
	m.HandleFunc("GET /machines", s.requireAuth(s.handleMachines))
	m.HandleFunc("GET /machines/{id}", s.requireAuth(s.handleMachine))
	m.HandleFunc("POST /machines/{id}/profile", s.adminPost(s.handleMachineProfile))
	m.HandleFunc("POST /machines/{id}/notification-rule", s.adminPost(s.handleMachineNotifyRule))
	m.HandleFunc("POST /machines/{id}/remote", s.adminPost(s.handleRemoteAction))
	m.HandleFunc("POST /machines/{id}/revoke", s.adminPost(s.handleMachineRevoke))
	m.HandleFunc("POST /machines/{id}/delete", s.adminPost(s.handleMachineDelete))
	m.HandleFunc("POST /machines/{id}/enable-reporting", s.adminPost(s.handleMachineEnableReporting))
	m.HandleFunc("POST /machines/{id}/variables", s.adminPost(s.handleMachineVariableSave))
	m.HandleFunc("POST /machines/{id}/variables/delete", s.adminPost(s.handleMachineVariableDelete))
	m.HandleFunc("POST /machines/{id}/configs", s.adminPost(s.handleMachineConfigs))
	m.HandleFunc("POST /machines/{id}/restore-test", s.adminPost(s.handleMachineRestoreTest))
	m.HandleFunc("POST /machines/{id}/jobs/delete", s.adminPost(s.handleMachineJobDelete))
	m.HandleFunc("POST /machines/{id}/merge", s.adminPost(s.handleMachineMerge))
	m.HandleFunc("GET /configs", s.requireAdminPage(s.handleConfigs))
	m.HandleFunc("POST /configs/import", s.adminUpload(maxConfigImportBytes+64<<10, "/configs", "config_import_too_large", s.handleConfigImport))
	m.HandleFunc("GET /configs/new", s.requireAdminPage(s.handleConfigNew))
	m.HandleFunc("POST /configs", s.adminPost(s.handleConfigCreate))
	m.HandleFunc("GET /configs/{id}", s.requireAdminPage(s.handleConfigEdit))
	m.HandleFunc("POST /configs/{id}", s.adminPost(s.handleConfigUpdate))
	m.HandleFunc("POST /configs/{id}/archive", s.adminPost(s.handleConfigArchive))
	m.HandleFunc("GET /claim/{secret}", s.requireAdminPage(s.handleClaimGet))
	m.HandleFunc("POST /enrollments/{id}/approve", s.adminPost(s.handleEnrollmentApprove))
	m.HandleFunc("POST /enrollments/{id}/reject", s.adminPost(s.handleEnrollmentReject))
	m.HandleFunc("GET /jobs", s.requireAuth(s.handleJobs))
	m.HandleFunc("GET /jobs/{id}", s.requireAuth(s.handleJob))
	m.HandleFunc("POST /jobs/{id}/rule", s.adminPost(s.handleJobRule))
	m.HandleFunc("POST /jobs/{id}/delete", s.adminPost(s.handleJobRunDelete))
	m.HandleFunc("GET /alerts", s.requireAuth(s.handleAlerts))
	m.HandleFunc("POST /alerts/{id}/{action}", s.adminPost(s.handleAlertStatus))
	m.HandleFunc("POST /alerts/deliveries/{id}/retry", s.adminPost(s.handleRetryDelivery))
	m.HandleFunc("GET /monitoring", s.requireAdminPage(s.handleMonitoring))
	m.HandleFunc("POST /monitoring/profiles", s.adminPost(s.handleMonitoringProfileCreate))
	m.HandleFunc("POST /monitoring/profiles/{id}", s.adminPost(s.handleMonitoringProfileUpdate))
	m.HandleFunc("POST /monitoring/profiles/{id}/delete", s.adminPost(s.handleMonitoringProfileDelete))
	m.HandleFunc("GET /cases", s.requireAuth(s.handleCases))
	m.HandleFunc("POST /cases/enable", s.adminPost(s.handleCaseEnable))
	m.HandleFunc("POST /cases/disable", s.adminPost(s.handleCaseDisable))
	m.HandleFunc("GET /cases/{id}", s.requireAuth(s.handleCaseDetail))
	m.HandleFunc("POST /cases/{id}/resolve", s.adminPost(s.handleCaseResolve))
	m.HandleFunc("POST /cases/{id}/ack", s.adminPost(s.handleCaseAck))
	m.HandleFunc("POST /restore-policies", s.adminPost(s.handleRestorePolicyCreate))
	m.HandleFunc("POST /restore-policies/{id}", s.adminPost(s.handleRestorePolicyUpdate))
	m.HandleFunc("POST /restore-policies/{id}/delete", s.adminPost(s.handleRestorePolicyDelete))
	m.HandleFunc("GET /restore-tests/{id}", s.requireAuth(s.handleRestoreTestView))
	m.HandleFunc("GET /events", s.requireAuth(s.handleEvents))
	m.HandleFunc("GET /events/stream", s.requireAuth(s.handleEventStream))
	m.HandleFunc("GET /export/jobs.csv", s.requireAuth(s.handleExportJobs))
	m.HandleFunc("GET /export/jobs.json", s.requireAuth(s.handleExportJobs))
	m.HandleFunc("GET /export/events.csv", s.requireAuth(s.handleExportEvents))
	m.HandleFunc("GET /export/events.json", s.requireAuth(s.handleExportEvents))
	m.HandleFunc("GET /export/machines.csv", s.requireAuth(s.handleExportMachines))
	m.HandleFunc("GET /export/machines.json", s.requireAuth(s.handleExportMachines))
	m.HandleFunc("GET /export/runs/{file}", s.requireAuth(s.handleExportRun))
	m.HandleFunc("GET /links", s.requireAdminPage(s.handleLinks))
	m.HandleFunc("POST /links", s.adminPost(s.handleLinkCreate))
	m.HandleFunc("POST /links/{id}/revoke", s.adminPost(s.handleLinkRevoke))
	m.HandleFunc("POST /links/{id}/configs", s.adminPost(s.handleLinkConfigs))
	m.HandleFunc("GET /links/{id}/preload.json", s.requireAdminPage(s.handleLinkPreload))
	m.HandleFunc("GET /organizations", s.requireAdminPage(s.handleOrganizations))
	m.HandleFunc("POST /organizations", s.adminPost(s.handleOrganizationCreate))
	m.HandleFunc("POST /organizations/switch", s.authPost(s.handleOrganizationSwitch))
	m.HandleFunc("POST /organizations/{id}", s.adminPost(s.handleOrganizationUpdate))
	m.HandleFunc("POST /organizations/{id}/delete", s.adminPost(s.handleOrganizationDelete))
	m.HandleFunc("GET /users", s.requireAdminPage(s.handleUsers))
	m.HandleFunc("POST /users", s.adminPost(s.handleUserCreate))
	m.HandleFunc("POST /users/{id}/update", s.adminPost(s.handleUserUpdate))
	m.HandleFunc("POST /users/{id}/delete", s.adminPost(s.handleUserDelete))
	m.HandleFunc("POST /invitations", s.adminPost(s.handleInvitationCreate))
	m.HandleFunc("POST /invitations/{id}/revoke", s.adminPost(s.handleInvitationRevoke))
	m.HandleFunc("GET /invite/{token}", s.handleInviteGet)
	m.HandleFunc("POST /invite/{token}", s.handleInvitePost)
	m.HandleFunc("GET /teams", s.requireAdminPage(s.handleTeams))
	m.HandleFunc("POST /teams", s.adminPost(s.handleTeamCreate))
	m.HandleFunc("POST /teams/{id}", s.adminPost(s.handleTeamUpdate))
	m.HandleFunc("POST /teams/{id}/delete", s.adminPost(s.handleTeamDelete))
	m.HandleFunc("GET /logs", s.requireAdminPage(s.handleLogs))
	m.HandleFunc("GET /export/logs.csv", s.requireAdminPage(s.handleExportLogs))
	m.HandleFunc("GET /export/logs.json", s.requireAdminPage(s.handleExportLogs))
	m.HandleFunc("GET /settings", s.requireAdminPage(s.handleSettings))
	m.HandleFunc("POST /settings/enrollment-tokens", s.adminPost(s.handleCreateEnrollmentToken))
	m.HandleFunc("POST /settings/retention", s.adminPost(s.handleRetention))
	m.HandleFunc("POST /settings/allowlists", s.adminPost(s.handleAllowlists))
	m.HandleFunc("POST /settings/notifications", s.adminPost(s.handleNotificationSettings))
	m.HandleFunc("POST /settings/notifications/test", s.adminPost(s.handleNotificationTest))
	m.HandleFunc("POST /settings/summary", s.adminPost(s.handleSummarySettings))
	m.HandleFunc("POST /settings/summary/send", s.adminPost(s.handleSummarySend))
	m.HandleFunc("GET /settings/ntfy-qr.png", s.requireAdminPage(s.handleNtfyQR))
	m.HandleFunc("GET /settings/database/backup", s.requireAdminPage(s.handleDatabaseBackup))
	m.HandleFunc("POST /settings/database/restore", s.adminUpload(512<<20, "/settings#database", "bad_request", s.handleDatabaseRestore))
	m.HandleFunc("POST /settings/version", s.adminPost(s.handleVersionSettings))
	m.HandleFunc("POST /settings/version/refresh", s.adminPost(s.handleVersionRefresh))
	m.HandleFunc("POST /settings/console-version/refresh", s.adminPost(s.handleConsoleVersionRefresh))
	m.HandleFunc("POST /settings/database/prune", s.adminPost(s.handleRunPrune))
	m.HandleFunc("POST /settings/database/clear-alerts", s.adminPost(s.handleClearResolvedAlerts))
	m.HandleFunc("POST /settings/notifications/rotate-secret", s.adminPost(s.handleRotateWebhookSecret))
	m.HandleFunc("POST /settings/notifications/{channel}/resume", s.adminPost(s.handleNotificationResume))
	m.HandleFunc("POST /settings/webhooks", s.adminPost(s.handleWebhookCreate))
	m.HandleFunc("POST /settings/webhooks/{id}", s.adminPost(s.handleWebhookUpdate))
	m.HandleFunc("POST /settings/webhooks/{id}/delete", s.adminPost(s.handleWebhookDelete))
	m.HandleFunc("POST /settings/webhooks/{id}/test", s.adminPost(s.handleWebhookTest))
	m.HandleFunc("POST /settings/webhooks/{id}/resume", s.adminPost(s.handleWebhookResume))
	m.HandleFunc("POST /settings/group-notifications", s.adminPost(s.handleGroupNotificationRule))
	m.HandleFunc("POST /settings/confidential", s.adminPost(s.handleConfidentialMode))
	m.HandleFunc("POST /settings/sso", s.adminPost(s.handleSSOSettings))
	m.HandleFunc("POST /settings/psa", s.adminPost(s.handlePSASettings))
	m.HandleFunc("POST /settings/collect", s.adminPost(s.handleCollectLogs))
	m.HandleFunc("POST /settings/api-keys", s.adminPost(s.handleCreateAPIKey))
	m.HandleFunc("POST /settings/api-keys/{id}/revoke", s.adminPost(s.handleRevokeAPIKey))
	m.HandleFunc("POST /settings/integration-keys", s.adminPost(s.handleCreateIntegrationKey))

	// Local integration API for RMM/PSA polling (bearer integration keys)
	m.HandleFunc("GET /integrations/v1/identity", s.handleIntegrationIdentity)
	m.HandleFunc("GET /integrations/v1/organizations", s.handleIntegrationOrganizations)
	m.HandleFunc("GET /integrations/v1/machines", s.handleIntegrationMachines)
	m.HandleFunc("GET /integrations/v1/machines/{machineId}", s.handleIntegrationMachine)
	m.HandleFunc("GET /integrations/v1/alerts", s.handleIntegrationAlerts)
	m.HandleFunc("POST /integrations/v1/alerts/{alertId}/acknowledge", s.handleIntegrationAcknowledge)
	m.HandleFunc("GET /integrations/v1/events", s.handleIntegrationEvents)
	m.HandleFunc("POST /integrations/psa/callback", s.handlePSACallback)

	// Read-only JSON API (session or read-scope API key)
	m.HandleFunc("GET /api/summary", s.requireReadAPI(s.handleAPISummary))
	m.HandleFunc("GET /api/lastbackup/{name}", s.requireReadAPI(s.handleAPILastBackup))
	m.HandleFunc("GET /api/v1/overview", s.requireReadAPI(s.handleAPIOverview))
	m.HandleFunc("GET /api/v1/machines", s.requireReadAPI(s.handleAPIMachines))
	m.HandleFunc("GET /api/v1/jobs", s.requireReadAPI(s.handleAPIJobs))
	m.HandleFunc("GET /api/v1/events", s.requireReadAPI(s.handleAPIEvents))
	m.HandleFunc("GET /api/v1/alerts", s.requireReadAPI(s.handleAPIAlerts))
	m.HandleFunc("GET /api/v1/stats", s.requireReadAPI(s.handleAPIStats))
	m.HandleFunc("POST /api/v1/upload", s.requireUploadAPI(s.handleAPIUpload))

	m.HandleFunc("/", s.handleNotFound)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if stripped := stripBasePath(r.URL.Path, s.cfg.requestPrefix(r)); stripped != r.URL.Path {
		r2 := r.Clone(r.Context())
		r2.URL.Path = stripped
		r2.URL.RawPath = ""
		r = r2
	}
	if r.URL.Path != "/healthz" && !s.ipAllowed(r) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/integrations/") {
			writeIntegrationError(w, http.StatusForbidden, "address not allowed")
		} else {
			http.Error(w, "address not allowed", http.StatusForbidden)
		}
		return
	}
	s.setSecurityHeaders(w, r)
	s.mux.ServeHTTP(w, r)
}

func (s *Server) setSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if strings.HasPrefix(s.cfg.ExternalBase(r), "https://") {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func (s *Server) handleRobots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.store.db.PingContext(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	http.NotFound(w, r)
}

// --- flash/notice codes (kept out of the session so redirects stay stateless) ---

var noticeText = map[string]string{
	"approved":                  "Machine approved. It can connect on its next claim poll.",
	"rejected":                  "Enrollment rejected.",
	"revoked":                   "Machine revoked. Its token and callback URLs no longer work.",
	"machine_deleted":           "Machine deleted with its reports and console configuration. Duplicati backup data was not touched.",
	"reporting":                 "Reporting setup confirmed. Callback URLs will be delivered now or on the machine's next connection.",
	"token_created":             "Enrollment token created. Copy the URL now; the token is not shown again.",
	"link_created":              "Registration link created. Copy it from the one-time panel or the table below.",
	"link_revoked":              "Registration link revoked. Future registrations using it are rejected.",
	"link_configs":              "Registration link configurations saved. New machines receive them when they register; existing machines keep their current assignments.",
	"config_draft":              "Backup configuration draft saved. Submit it before assigning it to machines or links.",
	"config_saved":              "Backup configuration saved and sent to connected machines where it is applied.",
	"config_submitted":          "Backup configuration submitted and sent to assigned machines. Keep the generated encryption key safe if one was shown.",
	"config_imported":           "Backup configuration imported as a draft. Review it and submit it when ready.",
	"twofa_enabled":             "Two-factor authentication enabled. Save the recovery codes below; they are shown only once.",
	"twofa_disabled":            "Authenticator app two-factor authentication disabled.",
	"webauthn_added":            "Passkey or security key added.",
	"webauthn_removed":          "Passkey or security key removed.",
	"config_archived":           "Backup configuration archived. Remote backup files are not deleted.",
	"configs_saved":             "Assigned backups saved and sent to connected machines.",
	"variable_saved":            "Machine variable saved and configurations using it were sent to the machine.",
	"variable_deleted":          "Machine variable deleted and configurations were re-evaluated.",
	"password":                  "Password changed. Other sessions were signed out.",
	"retention":                 "Retention updated.",
	"signed_out":                "You have been signed out.",
	"session_cleanup":           "Password changed, but other browser sessions could not be signed out. Restart the console if you need to force this.",
	"profile":                   "Machine profile and tags updated.",
	"rule":                      "Backup rule saved.",
	"machine_rule":              "Machine notification settings saved.",
	"notify_saved":              "Notification settings saved. Send a test before relying on them.",
	"notify_test":               "Test notification sent.",
	"alert":                     "Alert updated.",
	"delivery_retry":            "Delivery queued for retry. Maintenance sends it within about a minute.",
	"collected":                 "Backup logs collected from the Duplicati server. Existing runs were skipped.",
	"bulk_collected":            "Bulk direct import finished without saving connectors; see Event Logs for per-host summary.",
	"remote_started":            "Duplicati accepted the start request. The run will appear through the normal reports.",
	"remote_stopped":            "Duplicati accepted the stop request for the task started by this console.",
	"api_key_created":           "Read-only API key created. Copy it now; it is not shown again.",
	"api_key_revoked":           "API key revoked. Requests using it are rejected immediately.",
	"user_created":              "User created.",
	"user_updated":              "User updated.",
	"user_deleted":              "User deleted.",
	"restore_policy_saved":      "Restore test policy saved. Due dates and connected machines update immediately.",
	"restore_policy_deleted":    "Restore test policy deleted.",
	"restore_test_queued":       "Restore test queued on the machine. Results appear when the machine reports it.",
	"cases_enabled":             "Alert cases are on. New reported problems open or repeat cases from now on.",
	"cases_disabled":            "Alert cases are off. Existing open cases stay as they are and expire after 30 days.",
	"case_resolved":             "Case resolved by hand.",
	"case_acked":                "Case acknowledged. Repeated reports are counted without being treated as new incidents.",
	"monitoring_saved":          "Monitoring profile saved. Recent reports are analyzed immediately.",
	"monitoring_deleted":        "Monitoring profile deleted.",
	"allowlist_saved":           "IP allowlists saved and enforced immediately.",
	"webhook_secret_rotated":    "Webhook signing secret rotated. Copy the new secret now; it is shown only once.",
	"channel_resumed":           "Notification channel resumed. New alerts will be queued for it again.",
	"group_rule_saved":          "Group notification settings saved.",
	"summary_saved":             "Daily summary settings saved.",
	"summary_sent":              "Daily summary email sent.",
	"job_run_deleted":           "Run history entry deleted from the console. Duplicati backup data was not touched.",
	"job_history_deleted":       "Backup job console history deleted (runs, rules, restore tests and alerts). Duplicati backup data was not touched.",
	"machine_merged":            "Machine merged into this one. Its runs, alerts, restore tests, rules and variables moved here; Duplicati backup data was not touched.",
	"database_restore_staged":   "Database restore uploaded and validated. Restart the console (or container) to apply it; the current database stays active until then.",
	"database_pruned":           "Retention cleanup ran using the configured history retention.",
	"alerts_cleared":            "Resolved alert history older than the configured retention window was cleared.",
	"version_saved":             "Duplicati version channel settings saved.",
	"version_refreshed":         "Duplicati version channel refreshed.",
	"console_version_refreshed": "DupliConsole version check refreshed.",
	"confidential_saved":        "Confidential processing setting saved and pushed to connected machines.",
	"integration_key_created":   "Integration API key created. Copy it now; it is not shown again.",
	"organization_created":      "Organization created.",
	"organization_updated":      "Organization updated.",
	"organization_deleted":      "Organization deleted.",
	"preferences_saved":         "Display preferences saved.",
	"team_created":              "Team created.",
	"team_updated":              "Team updated.",
	"team_deleted":              "Team deleted.",
	"invitation_created":        "Invitation created. Copy the link now; it is shown only once.",
	"invitation_revoked":        "Invitation revoked.",
	"account_created":           "Account created from invitation. Sign in to continue.",
	"sso_saved":                 "SSO settings saved. The login page will show the updated provider.",
	"psa_saved":                 "PSA ticketing settings saved.",
	"webhook_saved":             "Webhook saved.",
	"webhook_deleted":           "Webhook deleted.",
}

var errorText = map[string]string{
	"not_found":                      "That item no longer exists.",
	"expired":                        "That enrollment has expired.",
	"not_pending":                    "That enrollment is no longer pending.",
	"bad_request":                    "The request could not be processed.",
	"password":                       "The current password is incorrect.",
	"weak_password":                  "Use a new password of at least 10 characters.",
	"mismatch":                       "The new passwords do not match.",
	"token_label":                    "Give the enrollment token a short label.",
	"token_expiry":                   "Expiry must be between 1 hour and 30 days.",
	"link_expiry":                    "Link expiry must be between 1 hour and 1 year.",
	"link_uses":                      "Use limit must be between 0 (unlimited) and 100000 machines.",
	"config_in_use":                  "This configuration is still assigned to a machine or an active registration link. Unassign it first.",
	"config_invalid":                 "Only submitted backup configurations can be assigned.",
	"config_import_invalid":          "That file is not a valid Duplicati configuration export (.cfg or .json).",
	"config_import_encrypted":        "Encrypted Duplicati configuration files are not supported. Export the configuration without encryption first.",
	"config_import_too_large":        "That configuration file is too large to import.",
	"twofa_expired":                  "Your sign-in verification expired. Sign in again.",
	"twofa_failed":                   "Two-factor verification failed. Try again.",
	"twofa_invalid":                  "That authentication code is not correct.",
	"totp_invalid":                   "That authentication code is not correct.",
	"totp_not_pending":               "Start authenticator app setup first.",
	"totp_already_enabled":           "Disable the current authenticator app before setting up a new one.",
	"webauthn_failed":                "Passkey or security key verification failed.",
	"webauthn_name":                  "Give this passkey or security key a name.",
	"webauthn_limit":                 "You can register up to 10 passkeys or security keys.",
	"webauthn_unavailable":           "Passkeys and security keys require HTTPS and a hostname (or localhost).",
	"variable_name":                  "Variable names start with a lowercase letter and use up to 64 lowercase letters, digits and underscores.",
	"variable_value":                 "A variable value is required and can be up to 4096 characters.",
	"variable_secret_plain":          "A secret variable can only become plain together with a new value.",
	"retention":                      "Retention must be between 1 and 3650 days.",
	"rule":                           "Choose a notification mode, a schedule from 0 to 43200 minutes, and tolerance from 0 to 10080 minutes.",
	"notify_config":                  "Check the enabled notification channel: server, topic, recipients and URLs must be valid.",
	"smtp_env":                       "SMTP transport is not configured. Set SMTP_HOST, SMTP_FROM and the other SMTP_* values in .env, restart, then enable email.",
	"notify_channel":                 "Unknown notification channel.",
	"notify_test":                    "The test notification failed. Check the server log and channel settings.",
	"collect_failed":                 "Could not collect backup logs. Check the URL, password, TLS options and that this console can reach the Duplicati server.",
	"remote_disabled":                "Remote actions are disabled on this server. Set ENABLE_REMOTE_ACTIONS=true to allow the start and stop controls.",
	"remote_connector":               "A configured direct Duplicati connection is required for remote actions.",
	"remote_action":                  "Duplicati rejected the remote action or returned an error. Check the console log and the server state.",
	"remote_no_task":                 "There is no active task started by this console to stop.",
	"integration_key_label":          "Give the integration key a short name.",
	"integration_key_scope":          "Choose at least one integration scope: machines.read, alerts.read or alerts.acknowledge.",
	"integration_key_expiry":         "Choose a valid integration key expiry: never, 30 days, 90 days or 1 year.",
	"organization_name":              "Give the organization a name of up to 80 characters.",
	"organization_parent":            "Choose an existing parent organization.",
	"organization_cycle":             "That organization change would create a hierarchy cycle.",
	"organization_in_use":            "Move or remove child organizations and machines before deleting this organization.",
	"organization_root":              "The root organization cannot be deleted.",
	"organization_not_found":         "That organization no longer exists.",
	"organization_invalid":           "Choose an existing organization for this machine.",
	"preferences_invalid":            "Choose a valid display preference.",
	"team_invalid":                   "Team names must be 1 to 80 characters.",
	"team_taken":                     "A team with that name already exists.",
	"invitation_email":               "Enter a valid email address or leave it empty for a copyable invite link.",
	"invitation_username":            "Invited usernames use 2–64 letters, digits, dots, dashes or underscores.",
	"invitation_expiry":              "Invitation expiry must be between 1 hour and 30 days.",
	"invitation_invalid":             "That invitation is no longer valid.",
	"invitation_expired":             "That invitation has expired. Ask an administrator for a new link.",
	"sso_invalid":                    "Check the SSO issuer URL (http/https), client ID, client secret and scopes (must include openid).",
	"sso_disabled":                   "Single sign-on is not enabled.",
	"sso_discovery":                  "Could not load the SSO discovery document. Check the issuer URL and console network access.",
	"sso_state":                      "The SSO sign-in response was invalid or expired. Try signing in again.",
	"sso_denied":                     "The SSO provider declined or cancelled the sign-in.",
	"sso_failed":                     "SSO sign-in could not be completed.",
	"sso_domain":                     "Your SSO email domain is not allowed for this console.",
	"sso_no_account":                 "No console account matches that SSO identity and automatic account creation is off.",
	"sso_user_disabled":              "That SSO account is disabled in this console.",
	"psa_invalid":                    "Enter a valid http/https PSA webhook URL; it is required when ticketing is enabled.",
	"webhook_invalid":                "Check the webhook name, URL, headers (Name: Value per line), event subscription and JSON body template.",
	"api_key_label":                  "Give the API key a short label.",
	"api_key_scope":                  "Choose a valid API key scope: read, upload or read + upload.",
	"api_key_rate":                   "Rate limit must be between 0 (unlimited) and 100000 requests per minute.",
	"user_invalid":                   "Usernames use 2–64 letters, digits, dots, dashes or underscores.",
	"user_password":                  "User passwords must be between 10 and 256 characters.",
	"user_taken":                     "That username is already in use.",
	"user_email":                     "Enter a valid email address for SSO linking, or leave the field empty.",
	"user_last_admin":                "The console needs at least one active administrator.",
	"user_self":                      "You cannot disable or delete the account you are signed in with.",
	"restore_policy_invalid":         "Check the policy name, interval (at least one hour), test frequency (shorter than the interval) and patterns.",
	"restore_test_offline":           "Restore tests need a connected machine with console control enabled.",
	"restore_test_failed":            "The machine did not queue the restore test. It may be offline, have console control disabled, or not support restore tests.",
	"restore_test_no_jobs":           "No backup jobs have reported from this machine yet, so there is nothing to restore test.",
	"monitoring_invalid":             "Check the monitoring profile name, type, learning reports (3–100), threshold (1–99%) and tolerance (1–10).",
	"allowlist_invalid":              "Enter comma-separated IPv4/IPv6 addresses or CIDR ranges, or leave the field empty to allow every address.",
	"allowlist_lockout":              "The dashboard allowlist would block your current address. Add your address before saving it.",
	"summary_invalid":                "Check the daily summary hour (0–23 UTC), recipients, and template lengths (subject 200, body 10000).",
	"summary_failed":                 "Could not send the daily summary email. Check SMTP configuration and recipients.",
	"database_backup_failed":         "Could not create the database backup snapshot. Check the console logs.",
	"database_restore_invalid":       "That file is not a valid DupliConsole SQLite database. Upload a backup created by this console.",
	"version_invalid":                "Choose a valid Duplicati update channel and a refresh interval from 0 to 720 hours.",
	"version_refresh_failed":         "Could not read the Duplicati update manifest. Check console network access and try again.",
	"console_version_refresh_failed": "Could not read the DupliConsole image manifest from ghcr.io. Check console network access and try again.",
	"confidential_unavailable":       "This feature is unavailable while confidential processing mode is enabled.",
}

func flashFromQuery(r *http.Request) (notice, errMsg string) {
	if code := r.URL.Query().Get("ok"); code != "" {
		notice = noticeText[code]
	}
	if code := r.URL.Query().Get("err"); code != "" {
		errMsg = errorText[code]
	}
	return notice, errMsg
}

// --- session / auth middleware ---

func (s *Server) cookiePath() string {
	if p := s.cfg.BasePath(); p != "" {
		return p
	}
	return "/"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     s.cookiePath(),
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.ExternalBase(r), "https://"),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     s.cookiePath(),
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.ExternalBase(r), "https://"),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) sessionFromRequest(r *http.Request) (Session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return Session{}, false
	}
	sess, err := s.store.GetSession(r.Context(), sha256Hex(c.Value), time.Now().UTC())
	if err != nil {
		return Session{}, false
	}
	return sess, true
}

func sessionFromCtx(r *http.Request) Session {
	sess, _ := r.Context().Value(sessionCtxKey).(Session)
	return sess
}

func wantsJSON(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/events/stream" || r.URL.Query().Get("partial") == "1"
}

func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return "/"
	}
	return next
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hasAdmin, err := s.store.HasAdmin(r.Context())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if !hasAdmin {
			if wantsJSON(r) {
				writeJSONError(w, http.StatusServiceUnavailable, "setup required")
				return
			}
			http.Redirect(w, r, s.cfg.PublicURL(r, "/setup"), http.StatusSeeOther)
			return
		}
		sess, ok := s.sessionFromRequest(r)
		if !ok {
			if wantsJSON(r) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, s.cfg.PublicURL(r, "/login")+"?next="+url.QueryEscape(safeNext(r.URL.Path)), http.StatusSeeOther)
			return
		}
		viewer := Viewer{UserID: sess.UserID, Username: sess.Username, Role: sess.Role}
		grants, err := s.store.ListEffectiveUserGrants(r.Context(), sess.UserID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		backupGrants, berr := s.store.ListEffectiveUserBackupGrants(r.Context(), sess.UserID)
		if berr != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if viewer.IsAdmin() || (len(grants) == 0 && len(backupGrants) == 0) {
			viewer.All = true
		} else {
			viewer.MachineIDs = map[string]bool{}
			viewer.Groups = map[string]bool{}
			for _, g := range grants {
				if g.Scope == "group" {
					viewer.Groups[g.Value] = true
				} else if g.Scope == "machine" {
					viewer.MachineIDs[g.Value] = true
				}
			}
			viewer.Backups = map[string]bool{}
			viewer.BackupMachineIDs = map[string]bool{}
			for _, g := range backupGrants {
				viewer.Backups[backupGrantKey(g.MachineID, g.BackupID)] = true
				viewer.BackupMachineIDs[g.MachineID] = true
			}
		}
		viewer.OrganizationID = DefaultOrganizationID
		if c, cerr := r.Cookie(orgCookieName); cerr == nil && c.Value != "" {
			if _, oerr := s.store.GetOrganization(r.Context(), c.Value); oerr == nil {
				viewer.OrganizationID = c.Value
			}
		}
		if viewer.OrganizationID != DefaultOrganizationID {
			if ids, ierr := s.store.OrganizationSubtreeIDs(r.Context(), viewer.OrganizationID); ierr == nil && len(ids) > 0 {
				viewer.OrganizationIDs = map[string]bool{}
				for _, id := range ids {
					viewer.OrganizationIDs[id] = true
				}
			}
		}
		if !viewer.All || len(viewer.OrganizationIDs) > 0 {
			if machines, merr := s.store.ListMachines(r.Context()); merr == nil {
				viewer.MachineOrgs = map[string]string{}
				viewer.FullMachineIDs = map[string]bool{}
				for _, m := range machines {
					viewer.MachineOrgs[m.ID] = machineOrganizationID(m)
					if !viewer.All && (viewer.MachineIDs[m.ID] || (m.GroupName != "" && viewer.Groups[m.GroupName])) {
						viewer.FullMachineIDs[m.ID] = true
					}
				}
			}
		}
		ctx := context.WithValue(r.Context(), sessionCtxKey, sess)
		ctx = context.WithValue(ctx, viewerCtxKey, viewer)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAdminPage(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if !sessionFromCtx(r).IsAdmin() {
			s.renderMessage(w, r, http.StatusForbidden, "Administrator access required", "Administrator access required",
				"This page is only available to administrators.")
			return
		}
		next(w, r)
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess Session)

func parseAuthedForm(w http.ResponseWriter, r *http.Request, sess Session) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	token := r.PostForm.Get("csrf")
	if subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return false
	}
	return true
}

// adminPost enforces authentication, administrator role, a bounded form body
// and the per-session CSRF token for every state-changing admin form.
func (s *Server) adminPost(next authedHandler) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFromCtx(r)
		if !sess.IsAdmin() {
			http.Error(w, "administrator access required", http.StatusForbidden)
			return
		}
		if !parseAuthedForm(w, r, sess) {
			return
		}
		next(w, r, sess)
	})
}

// authPost is for forms any signed-in user may submit, such as sign out.
func (s *Server) authPost(next authedHandler) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFromCtx(r)
		if !parseAuthedForm(w, r, sess) {
			return
		}
		next(w, r, sess)
	})
}

func (s *Server) authJSONPost(next authedHandler) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFromCtx(r)
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.CSRF)) != 1 {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next(w, r, sess)
	})
}

// --- login rate limiter (in memory; reset on restart) ---

type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]limiterEntry
}

type limiterEntry struct {
	failures int
	reset    time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{entries: map[string]limiterEntry{}} }

func (l *loginLimiter) allowed(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return true
	}
	if !e.reset.After(now) {
		delete(l.entries, key)
		return true
	}
	return e.failures < 10
}

const maxLimiterEntries = 4096

func (l *loginLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= maxLimiterEntries {
		for k, e := range l.entries {
			if !e.reset.After(now) {
				delete(l.entries, k)
			}
		}
		for len(l.entries) >= maxLimiterEntries {
			for k := range l.entries {
				delete(l.entries, k)
				break
			}
		}
	}
	e := l.entries[key]
	if !e.reset.After(now) {
		e = limiterEntry{failures: 0, reset: now.Add(5 * time.Minute)}
	}
	e.failures++
	l.entries[key] = e
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.entries, key)
	l.mu.Unlock()
}

// windowLimiter counts accepted requests per key in a fixed window. It bounds
// its map so even a distributed flood cannot grow memory without limit.
type windowLimiter struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	maxEntries int
	entries    map[string]windowEntry
}

type windowEntry struct {
	start time.Time
	count int
}

func newWindowLimiter(limit int, window time.Duration) *windowLimiter {
	return &windowLimiter{limit: limit, window: window, maxEntries: maxLimiterEntries, entries: map[string]windowEntry{}}
}

func (l *windowLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if ok && now.Sub(e.start) >= l.window {
		delete(l.entries, key)
		ok = false
	}
	if !ok {
		if len(l.entries) >= l.maxEntries {
			for k, old := range l.entries {
				if now.Sub(old.start) >= l.window {
					delete(l.entries, k)
				}
			}
			for len(l.entries) >= l.maxEntries {
				for k := range l.entries {
					delete(l.entries, k)
					break
				}
			}
		}
		l.entries[key] = windowEntry{start: now, count: 1}
		return true
	}
	if e.count >= l.limit {
		return false
	}
	e.count++
	l.entries[key] = e
	return true
}

// clientLimitKey returns the address used for rate limiting. With a trusted
// proxy, X-Forwarded-For is read from right to left: entries added by our
// trusted proxies are skipped, and the first untrusted address is the client.
// The leftmost value is attacker-controlled through proxies that append.
func clientLimitKey(r *http.Request, cfg Config) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.Trim(r.RemoteAddr, "[]")
	}
	if !cfg.TrustedProxy(r) {
		return host
	}
	var chain []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		chain = append(chain, strings.Split(header, ",")...)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil {
			continue
		}
		if cfg.trustedAddr(ip) {
			continue
		}
		return ip.Unmap().String()
	}
	return host
}

// --- small HTTP helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readBounded(w http.ResponseWriter, r *http.Request, max int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	defer r.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 32*1024)
	for {
		n, err := r.Body.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if int64(len(buf)) > max {
				return nil, http.ErrBodyReadAfterClose
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return buf, nil
			}
			return nil, err
		}
	}
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, route string, query url.Values) {
	path, fragment, hasFragment := strings.Cut(route, "#")
	dest := s.cfg.PublicURL(r, path)
	if len(query) > 0 {
		dest += "?" + query.Encode()
	}
	if hasFragment {
		dest += "#" + fragment
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

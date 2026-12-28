package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

type NotificationSettings struct {
	DefaultLevel   string
	NtfyEnabled    bool
	NtfyServer     string
	NtfyTopic      string
	NtfyToken      string
	EmailEnabled   bool
	SMTPHost       string
	SMTPPort       int
	SMTPUser       string
	SMTPPassword   string
	SMTPFrom       string
	SMTPTo         string
	SMTPTLS        bool
	WebhookSecret  string
	ChannelEvents  map[string]string
	TitleTemplate  string
	BodyTemplate   string
	ChannelTitles  map[string]string
	ChannelBodies  map[string]string
	ChannelFilters map[string]ChannelFilter
}

// ChannelFilter limits a notification channel to events matching every
// non-empty field. Values are comma-separated machine/backup names or ids and
// machine tags.
type ChannelFilter struct {
	Machines string
	Backups  string
	Tags     string
}

func splitChannelFilter(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		v := strings.ToLower(strings.TrimSpace(part))
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func channelFilterDimensionMatches(refs []string, raw string) bool {
	wanted := splitChannelFilter(raw)
	if len(wanted) == 0 {
		return true
	}
	for _, ref := range refs {
		ref = strings.ToLower(strings.TrimSpace(ref))
		if ref == "" {
			continue
		}
		for _, w := range wanted {
			if ref == w {
				return true
			}
		}
	}
	return false
}

func (f ChannelFilter) Matches(machineRefs, backupRefs, tags []string) bool {
	return channelFilterDimensionMatches(machineRefs, f.Machines) &&
		channelFilterDimensionMatches(backupRefs, f.Backups) &&
		channelFilterDimensionMatches(tags, f.Tags)
}

func (n NotificationSettings) ChannelFilterFor(channel string) ChannelFilter {
	if n.ChannelFilters == nil {
		return ChannelFilter{}
	}
	return n.ChannelFilters[channel]
}

func machineFilterRefs(m *Machine, fallbackName string) (refs, tags []string) {
	if m != nil {
		refs = append(refs, m.ID, m.ReportedMachineID, m.MachineName, m.DisplayName())
		tags = append(tags, m.Tags...)
	}
	refs = append(refs, fallbackName)
	return refs, tags
}

func (s *Server) machineLookup(ctx context.Context) map[string]*Machine {
	list, err := s.store.ListMachines(ctx)
	if err != nil {
		return nil
	}
	out := make(map[string]*Machine, len(list))
	for i := range list {
		out[list[i].ID] = &list[i]
	}
	return out
}

func channelAllowsEvent(n NotificationSettings, channel string, m *Machine, machineName, backupID, backupName string) bool {
	filter := n.ChannelFilterFor(channel)
	if strings.TrimSpace(filter.Machines) == "" && strings.TrimSpace(filter.Backups) == "" && strings.TrimSpace(filter.Tags) == "" {
		return true
	}
	refs, tags := machineFilterRefs(m, machineName)
	return filter.Matches(refs, []string{backupID, backupName}, tags)
}

var notificationEventKeys = []string{
	"backupreport.received.success",
	"backupreport.received.warning",
	"backupreport.received.failed",
	"backupreport.abnormality.detected",
	"restoretest.received.success",
	"restoretest.received.warning",
	"restoretest.received.failed",
	"restoretest.overdue",
	"alert.opened",
	"alert.repeated",
	"alert.resolved",
}

func resolvedByForReason(reason string) string {
	switch reason {
	case "A successful backup":
		return "SuccessReport"
	case "A passing restore test":
		return "RestoreTestPassed"
	case "A later report":
		return "Superseded"
	case "Closed by hand":
		return "Manual"
	case "Expired":
		return "Expired"
	default:
		return strings.TrimSpace(reason)
	}
}

// caseEventSourceKey maps a stored case event back to the event that caused it.
func caseEventSourceKey(problem, eventKind, source, resolvedReason string) string {
	switch eventKind {
	case caseOpened, caseReopened, caseRepeated:
		switch problem {
		case "backup_failed":
			return "backupreport.received.failed"
		case "backup_warning":
			return "backupreport.received.warning"
		case "backup_abnormality":
			return "backupreport.abnormality.detected"
		case "restore_test_failed":
			return "restoretest.received.failed"
		case "restore_test_overdue":
			return "restoretest.overdue"
		}
	case caseResolvedKind:
		switch source {
		case "backup report":
			switch resolvedReason {
			case "A successful backup":
				return "backupreport.received.success"
			case "A later report":
				if problem == "backup_failed" {
					return "backupreport.received.warning"
				}
				if problem == "backup_warning" {
					return "backupreport.received.failed"
				}
			}
		case "restore test report", "restore test policy":
			if resolvedReason == "A passing restore test" {
				return "restoretest.received.success"
			}
		}
	}
	return ""
}

func eventKeyForAlertKind(kind string) string {
	switch kind {
	case "backup_success":
		return "backupreport.received.success"
	case "backup_warning":
		return "backupreport.received.warning"
	case "backup_failed":
		return "backupreport.received.failed"
	case "backup_changed_files", "backup_slow":
		return "backupreport.abnormality.detected"
	case "restore_test_passed":
		return "restoretest.received.success"
	case "restore_test_warning":
		return "restoretest.received.warning"
	case "restore_test_failed":
		return "restoretest.received.failed"
	case "restore_test_overdue":
		return "restoretest.overdue"
	default:
		return "alert.opened"
	}
}

func (n NotificationSettings) ChannelHasEvent(channel, eventKey string) bool {
	raw := ""
	if n.ChannelEvents != nil {
		raw = strings.TrimSpace(n.ChannelEvents[channel])
	}
	if raw == "" || raw == "*" {
		return true
	}
	if raw == "none" {
		return false
	}
	for _, part := range strings.Split(raw, ",") {
		if strings.TrimSpace(part) == eventKey {
			return true
		}
	}
	return false
}

func (n NotificationSettings) NtfyConfigured() bool {
	return n.NtfyEnabled && strings.TrimSpace(n.NtfyServer) != "" && strings.TrimSpace(n.NtfyTopic) != ""
}
func (n NotificationSettings) EmailConfigured() bool {
	return n.EmailEnabled && strings.TrimSpace(n.SMTPHost) != "" && n.SMTPPort > 0 && strings.TrimSpace(n.SMTPTo) != "" && strings.TrimSpace(n.SMTPFrom) != ""
}

var notificationChannels = []string{"ntfy", "email"}

func validNotificationChannel(channel string) bool {
	for _, c := range notificationChannels {
		if c == channel {
			return true
		}
	}
	return false
}

func validDeliveryChannel(channel string) bool {
	if validNotificationChannel(channel) {
		return true
	}
	_, ok := parseWebhookChannel(channel)
	return ok
}

func (s *Server) encryptSetting(ctx context.Context, plain string) (string, error) {
	return encryptWithStore(ctx, s.store, plain)
}

func (s *Server) decryptSetting(ctx context.Context, stored string) (string, error) {
	return decryptWithStore(ctx, s.store, stored)
}

func (s *Server) setSecretSetting(ctx context.Context, key, plain string) error {
	enc, err := s.encryptSetting(ctx, plain)
	if err != nil {
		return err
	}
	return s.store.SetSetting(ctx, key, enc)
}

func (s *Server) getSecretSetting(ctx context.Context, key string) (string, error) {
	v, ok, err := s.store.GetSetting(ctx, key)
	if err != nil || !ok || v == "" {
		return "", err
	}
	return s.decryptSetting(ctx, v)
}

func (s *Server) boolSetting(ctx context.Context, key string) bool {
	v, ok, err := s.store.GetSetting(ctx, key)
	return err == nil && ok && (v == "1" || strings.EqualFold(v, "true"))
}

func (s *Server) stringSetting(ctx context.Context, key string) string {
	v, _, _ := s.store.GetSetting(ctx, key)
	return v
}

func (s *Server) notificationSettings(ctx context.Context) NotificationSettings {
	level := normalizeNotifyLevel(s.stringSetting(ctx, "notify.default_level"))
	if level == "" {
		level = NotifyError
	}
	n := NotificationSettings{
		DefaultLevel:  level,
		NtfyEnabled:   s.boolSetting(ctx, "notify.ntfy.enabled"),
		NtfyServer:    defaultString(s.stringSetting(ctx, "notify.ntfy.server"), "https://ntfy.sh"),
		NtfyTopic:     s.stringSetting(ctx, "notify.ntfy.topic"),
		EmailEnabled:  s.boolSetting(ctx, "notify.email.enabled"),
		SMTPTo:        s.stringSetting(ctx, "notify.email.to"),
		TitleTemplate: s.stringSetting(ctx, "notify.template.title"),
		BodyTemplate:  s.stringSetting(ctx, "notify.template.body"),
		// SMTP transport is read-only process configuration from the environment.
		SMTPHost:     s.cfg.SMTP.Host,
		SMTPPort:     s.cfg.SMTP.Port,
		SMTPUser:     s.cfg.SMTP.User,
		SMTPPassword: s.cfg.SMTP.Password,
		SMTPFrom:     s.cfg.SMTP.From,
		SMTPTLS:      s.cfg.SMTP.TLS,
	}
	n.NtfyToken, _ = s.getSecretSetting(ctx, "notify.ntfy.token")
	n.WebhookSecret, _ = s.getSecretSetting(ctx, "notify.webhook.secret")
	n.ChannelEvents = map[string]string{}
	n.ChannelTitles = map[string]string{}
	n.ChannelBodies = map[string]string{}
	n.ChannelFilters = map[string]ChannelFilter{}
	for _, ch := range notificationChannels {
		n.ChannelEvents[ch] = s.stringSetting(ctx, "notify."+ch+".events")
		n.ChannelTitles[ch] = s.stringSetting(ctx, "notify."+ch+".title_template")
		n.ChannelBodies[ch] = s.stringSetting(ctx, "notify."+ch+".body_template")
		n.ChannelFilters[ch] = ChannelFilter{
			Machines: s.stringSetting(ctx, "notify."+ch+".filter.machines"),
			Backups:  s.stringSetting(ctx, "notify."+ch+".filter.backups"),
			Tags:     s.stringSetting(ctx, "notify."+ch+".filter.tags"),
		}
	}
	return n
}

func (s *Server) saveNotificationSettings(ctx context.Context, n NotificationSettings) error {
	level := normalizeNotifyLevel(n.DefaultLevel)
	if level == "" {
		level = NotifyError
	}
	vals := map[string]string{
		"notify.default_level":  level,
		"notify.ntfy.enabled":   boolText(n.NtfyEnabled),
		"notify.ntfy.server":    strings.TrimRight(strings.TrimSpace(n.NtfyServer), "/"),
		"notify.ntfy.topic":     strings.TrimSpace(n.NtfyTopic),
		"notify.email.enabled":  boolText(n.EmailEnabled),
		"notify.email.to":       strings.TrimSpace(n.SMTPTo),
		"notify.template.title": strings.TrimSpace(n.TitleTemplate),
		"notify.template.body":  strings.TrimSpace(n.BodyTemplate),
	}
	for k, v := range vals {
		if err := s.store.SetSetting(ctx, k, v); err != nil {
			return err
		}
	}
	if err := s.setSecretSetting(ctx, "notify.ntfy.token", n.NtfyToken); err != nil {
		return err
	}
	if err := s.setSecretSetting(ctx, "notify.webhook.secret", n.WebhookSecret); err != nil {
		return err
	}
	if n.ChannelEvents != nil {
		for _, ch := range notificationChannels {
			raw := strings.TrimSpace(n.ChannelEvents[ch])
			if err := s.store.SetSetting(ctx, "notify."+ch+".events", raw); err != nil {
				return err
			}
		}
	}
	if n.ChannelTitles != nil {
		for _, ch := range notificationChannels {
			if err := s.store.SetSetting(ctx, "notify."+ch+".title_template", strings.TrimSpace(n.ChannelTitles[ch])); err != nil {
				return err
			}
		}
	}
	if n.ChannelBodies != nil {
		for _, ch := range notificationChannels {
			if err := s.store.SetSetting(ctx, "notify."+ch+".body_template", strings.TrimSpace(n.ChannelBodies[ch])); err != nil {
				return err
			}
		}
	}
	if n.ChannelFilters != nil {
		for _, ch := range notificationChannels {
			f := n.ChannelFilters[ch]
			for suffix, raw := range map[string]string{"machines": f.Machines, "backups": f.Backups, "tags": f.Tags} {
				if err := s.store.SetSetting(ctx, "notify."+ch+".filter."+suffix, normalizeChannelFilterInput(raw)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func normalizeChannelFilterInput(raw string) string {
	var parts []string
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		v := strings.TrimSpace(part)
		if v == "" {
			continue
		}
		if len(v) > 200 {
			v = clipRunes(v, 200)
		}
		key := strings.ToLower(v)
		if !seen[key] {
			seen[key] = true
			parts = append(parts, v)
		}
	}
	if len(parts) > 100 {
		parts = parts[:100]
	}
	return strings.Join(parts, ", ")
}

func boolText(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// validateOutboundURL accepts only HTTP(S) without embedded credentials.
// Private/loopback targets are intentionally allowed because self-hosted ntfy
// and webhook receivers commonly live on the operator's LAN.
func validateOutboundURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("URL must use http or https")
	}
	if u.Host == "" {
		return nil, errors.New("URL must include a host")
	}
	if u.User != nil {
		return nil, errors.New("put credentials in the dedicated fields, not in the URL")
	}
	return u, nil
}

func outboundClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type notificationPayload struct {
	Event              string     `json:"event"`
	Severity           string     `json:"severity"`
	Title              string     `json:"title"`
	Detail             string     `json:"detail"`
	Machine            string     `json:"machine,omitempty"`
	Backup             string     `json:"backup,omitempty"`
	AlertID            int64      `json:"alertId,omitempty"`
	Timestamp          time.Time  `json:"timestamp"`
	DeliveryID         string     `json:"-"`
	MachineID          string     `json:"-"`
	BackupID           string     `json:"-"`
	Kind               string     `json:"-"`
	CaseID             int64      `json:"-"`
	Incident           int        `json:"-"`
	SourceEventKey     string     `json:"-"`
	SourceID           string     `json:"-"`
	ResolvedBy         string     `json:"-"`
	OpenedAt           *time.Time `json:"-"`
	OrganizationID     string     `json:"-"`
	OrganizationName   string     `json:"-"`
	RootOrganizationID string     `json:"-"`
}

func (s *Server) sendNtfy(ctx context.Context, n NotificationSettings, msg notificationPayload) error {
	u, err := validateOutboundURL(n.NtfyServer)
	if err != nil {
		return err
	}
	topic := strings.TrimSpace(n.NtfyTopic)
	if topic == "" {
		return errors.New("ntfy topic is empty")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + url.PathEscape(topic)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(msg.Title+"\n\n"+msg.Detail))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", sanitizeHeader(msg.Title))
	req.Header.Set("X-Event", msg.Event)
	if severityRank(msg.Severity) >= 2 {
		req.Header.Set("Priority", "high")
		req.Header.Set("Tags", "rotating_light")
	} else {
		req.Header.Set("Tags", "warning")
	}
	if n.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+n.NtfyToken)
	}
	resp, err := outboundClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.ReplaceAll(s, "\n", " ")
}

func parseRecipients(raw string) ([]string, error) {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		addr, err := mail.ParseAddress(item)
		if err != nil || addr.Address != item {
			return nil, fmt.Errorf("invalid recipient %q", item)
		}
		out = append(out, addr.Address)
	}
	if len(out) == 0 {
		return nil, errors.New("no email recipients configured")
	}
	return out, nil
}

func (s *Server) sendEmail(ctx context.Context, n NotificationSettings, msg notificationPayload) error {
	recipients, err := parseRecipients(n.SMTPTo)
	if err != nil {
		return err
	}
	from, err := mail.ParseAddress(n.SMTPFrom)
	if err != nil {
		return errors.New("invalid sender address")
	}
	host := strings.TrimSpace(n.SMTPHost)
	if host == "" {
		return errors.New("SMTP host is empty")
	}
	subject := sanitizeHeader(msg.Title)
	var body bytes.Buffer
	body.WriteString("From: " + sanitizeHeader(from.String()) + "\r\n")
	body.WriteString("To: " + sanitizeHeader(strings.Join(recipients, ", ")) + "\r\n")
	body.WriteString("Subject: " + subject + "\r\n")
	body.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	body.WriteString("MIME-Version: 1.0\r\n")
	body.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	body.WriteString("\r\n")
	body.WriteString(msg.Title + "\r\n\r\n" + msg.Detail + "\r\n")

	addr := net.JoinHostPort(host, strconv.Itoa(n.SMTPPort))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if n.SMTPPort == 465 {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if n.SMTPPort != 465 && n.SMTPTLS {
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
	}
	if n.SMTPUser != "" {
		auth := smtp.PlainAuth("", n.SMTPUser, n.SMTPPassword, host)
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("SMTP authentication: %w", err)
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	for _, rcpt := range recipients {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(body.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func structuredWebhookPayload(s *Server, msg notificationPayload) map[string]any {
	eventKey := "notification.destination.test"
	severity := "Info"
	orgID := defaultString(msg.OrganizationID, DefaultOrganizationID)
	orgName := defaultString(msg.OrganizationName, "DupliConsole")
	rootOrgID := defaultString(msg.RootOrganizationID, orgID)
	data := map[string]any{}
	if msg.Event != "test" {
		if strings.Contains(msg.Event, ".") {
			eventKey = msg.Event
			switch strings.ToLower(strings.TrimSpace(msg.Severity)) {
			case "info":
				severity = "Info"
			case "critical", "error":
				severity = "Critical"
			default:
				severity = "Warning"
			}
		} else {
			eventKey = eventKeyForAlertKind(msg.Kind)
			severity = "Warning"
			switch eventKey {
			case "backupreport.received.success", "backupreport.received.warning", "backupreport.received.failed":
				severity = "Info"
				if eventKey == "backupreport.received.warning" {
					severity = "Warning"
				} else if eventKey == "backupreport.received.failed" {
					severity = "Critical"
				}
			case "restoretest.received.success", "restoretest.received.warning", "restoretest.received.failed":
				severity = "Info"
				if eventKey == "restoretest.received.warning" {
					severity = "Warning"
				} else if eventKey == "restoretest.received.failed" {
					severity = "Critical"
				}
			case "alert.opened":
				severity = "Warning"
			}
		}
		data = map[string]any{
			"eventKey": eventKey, "organizationId": orgID,
			"kind": msg.Kind, "machineId": msg.MachineID, "machineName": msg.Machine,
			"backupId": msg.BackupID, "backupName": msg.Backup,
			"alertId": msg.AlertID, "title": msg.Title, "detail": msg.Detail,
			"occurredAt": msg.Timestamp.UTC().Format(time.RFC3339),
		}
		if msg.CaseID > 0 {
			data["alertCaseId"] = fmt.Sprintf("alc_%d", msg.CaseID)
			data["incident"] = msg.Incident
			data["occurrences"] = msg.Incident
			data["kind"] = integrationCaseKind(msg.Kind)
			data["openedAt"] = nil
			if msg.OpenedAt != nil && !msg.OpenedAt.IsZero() {
				data["openedAt"] = msg.OpenedAt.UTC().Format(time.RFC3339)
			}
			data["sourceEventKey"] = nil
			if msg.SourceEventKey != "" {
				data["sourceEventKey"] = msg.SourceEventKey
			}
			data["sourceId"] = nil
			if msg.SourceID != "" {
				data["sourceId"] = msg.SourceID
			}
			if eventKey == "alert.resolved" {
				data["resolvedBy"] = nil
				if msg.ResolvedBy != "" {
					data["resolvedBy"] = msg.ResolvedBy
				}
			}
		}
	}
	id := "not_" + strings.TrimPrefix(msg.DeliveryID, "del_")
	if id == "not_" {
		id = "not_test_" + newRandomID(12)
	}
	var machine, backup any
	if msg.Machine != "" || msg.MachineID != "" {
		machine = map[string]string{"id": msg.MachineID, "name": msg.Machine}
	}
	if msg.Backup != "" || msg.BackupID != "" {
		backup = map[string]string{"id": msg.BackupID, "name": msg.Backup}
	}
	base := strings.TrimRight(s.cfg.BaseURL, "/")
	return map[string]any{
		"schemaVersion": 1,
		"id":            id,
		"eventKey":      eventKey,
		"severity":      severity,
		"occurredAt":    msg.Timestamp.UTC().Format(time.RFC3339),
		"organization":  map[string]string{"id": orgID, "name": orgName, "rootOrganizationId": rootOrgID},
		"machine":       machine,
		"backup":        backup,
		"summary":       msg.Title,
		"consoleUrl":    base + "/alerts",
		"data":          data,
	}
}

func ntfyQRPNG(subscribeURL string) ([]byte, error) {
	return qrcode.Encode(subscribeURL, qrcode.Medium, 220)
}

func maskedChannelTarget(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "configured"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

func (s *Server) sendNotification(ctx context.Context, channel string, n NotificationSettings, msg notificationPayload) error {
	switch channel {
	case "ntfy":
		return s.sendNtfy(ctx, n, msg)
	case "email":
		return s.sendEmail(ctx, n, msg)
	}
	if id, ok := parseWebhookChannel(channel); ok {
		wh, err := s.store.GetWebhook(ctx, id)
		if err != nil {
			return errors.New("webhook is missing")
		}
		if !wh.Enabled || strings.TrimSpace(wh.URL) == "" {
			return errors.New("webhook is disabled or incomplete")
		}
		return s.sendCustomWebhook(ctx, wh, n, msg)
	}
	return errors.New("unknown notification channel")
}

func (s *Server) testNotification(ctx context.Context, channel string) error {
	n := s.notificationSettings(ctx)
	if channel == "ntfy" && !n.NtfyConfigured() {
		return errors.New("ntfy is disabled or incomplete")
	}
	if channel == "email" && !n.EmailConfigured() {
		return errors.New("email is disabled or incomplete")
	}
	err := s.sendNotification(ctx, channel, n, notificationPayload{
		Event: "test", Severity: "info", Title: "DupliConsole test notification",
		Detail: "If you can read this, the " + channel + " channel is configured.", Timestamp: time.Now().UTC(),
	})
	if err == nil {
		s.setChannelPaused(ctx, channel, false, time.Now().UTC(), "Test succeeded")
	}
	return err
}

func (s *Server) channelPaused(ctx context.Context, channel string) bool {
	return s.boolSetting(ctx, "notify."+channel+".paused")
}

func (s *Server) setChannelPaused(ctx context.Context, channel string, paused bool, now time.Time, reason string) {
	key := "notify." + channel + ".paused"
	wasPaused := s.boolSetting(ctx, key)
	value := "0"
	if paused {
		value = "1"
	}
	if err := s.store.SetSetting(ctx, key, value); err != nil {
		return
	}
	if paused && !wasPaused {
		_ = s.store.AddEvent(ctx, "warning", "alert", "", fmt.Sprintf("Notification channel %s paused: %s", channel, reason), now)
	} else if !paused && wasPaused {
		_ = s.store.AddEvent(ctx, "info", "alert", "", fmt.Sprintf("Notification channel %s resumed: %s", channel, reason), now)
	}
}

func (s *Server) checkOverdueAlerts(ctx context.Context, now time.Time) {
	rules, err := s.store.ListJobRules(ctx)
	if err != nil {
		s.log.Warn("load job rules for overdue check", "err", err)
		return
	}
	for _, r := range rules {
		if r.ScheduleMinutes <= 0 && strings.TrimSpace(r.ScheduleTime) == "" {
			continue
		}
		fp := "job:" + r.MachineID + ":" + r.BackupID + ":overdue"
		last, err := s.store.LastSuccessfulRun(ctx, r.MachineID, r.BackupID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			s.log.Warn("load last successful run", "err", err)
			continue
		}
		ended := last.UpdatedAt
		if last.EndedAt != nil {
			ended = *last.EndedAt
		}
		interval := time.Duration(r.ScheduleMinutes) * time.Minute
		tolerance := time.Duration(maxInt(r.ToleranceMinutes, 0)) * time.Minute
		deadline := ended.Add(interval + tolerance)
		scheduleNote := fmt.Sprintf("interval %s, tolerance %s", durationShort(interval), durationShort(tolerance))
		if strings.TrimSpace(r.ScheduleTime) != "" {
			if next, ok := nextScheduledRun(ended, r.ScheduleTime, r.ScheduleDays); ok {
				deadline = next.Add(tolerance)
				days := r.ScheduleDays
				if days == "" {
					days = "every day"
				}
				scheduleNote = fmt.Sprintf("schedule %s UTC on %s, tolerance %s", r.ScheduleTime, days, durationShort(tolerance))
			}
		}
		if now.After(deadline) {
			name := r.BackupName
			if name == "" {
				name = last.BackupName
			}
			_, _, err = s.store.RaiseAlert(ctx, Alert{
				Fingerprint: fp, Kind: "backup_overdue", Severity: "warning", MachineID: r.MachineID,
				BackupID: r.BackupID, BackupName: name, RunID: last.ID,
				Title:  "Backup is overdue: " + defaultString(name, r.BackupID),
				Detail: fmt.Sprintf("Last successful run ended %s. Expected again by %s (%s).", ended.UTC().Format(time.RFC3339), deadline.UTC().Format(time.RFC3339), scheduleNote),
			}, now)
			if err != nil {
				s.log.Warn("raise overdue alert", "err", err)
			}
		} else if err := s.store.ResolveAlert(ctx, fp, now); err != nil {
			s.log.Warn("resolve overdue alert", "err", err)
		}
	}
}

func (s *Server) checkMonitoringAlerts(ctx context.Context, now time.Time) {
	rules, err := s.store.ListJobRules(ctx)
	if err != nil {
		s.log.Warn("load job rules for monitoring profiles", "err", err)
		return
	}
	for _, rule := range rules {
		runs, err := s.store.ListRuns(ctx, RunFilter{MachineID: rule.MachineID, BackupID: rule.BackupID, Limit: 21})
		if err != nil {
			s.log.Warn("load runs for monitoring profile", "err", err)
			continue
		}
		terminal := make([]Run, 0, len(runs))
		for _, r := range runs {
			if r.Terminal() {
				terminal = append(terminal, r)
			}
		}
		if len(terminal) == 0 {
			continue
		}
		latest := terminal[0]
		name := defaultString(rule.BackupName, defaultString(latest.BackupName, rule.BackupID))
		baseFP := "job:" + rule.MachineID + ":" + rule.BackupID + ":"

		changedFP := baseFP + "changed_files"
		if rule.ModifiedFilesThreshold > 0 && latest.ModifiedFiles > rule.ModifiedFilesThreshold {
			_, _, err = s.store.RaiseAlert(ctx, Alert{
				Fingerprint: changedFP, Kind: "backup_changed_files", Severity: "warning",
				MachineID: rule.MachineID, BackupID: rule.BackupID, BackupName: name, RunID: latest.ID,
				Title:  "Unusual number of changed files: " + name,
				Detail: fmt.Sprintf("Latest run reported %d changed files, above the configured threshold of %d.", latest.ModifiedFiles, rule.ModifiedFilesThreshold),
			}, now)
		} else {
			err = s.store.ResolveAlert(ctx, changedFP, now)
		}
		if err != nil {
			s.log.Warn("update changed-files alert", "err", err)
		}

		slowFP := baseFP + "slow"
		if rule.DurationAlertPercent > 0 && len(terminal) > 1 {
			var total time.Duration
			var count int
			for i := 1; i < len(terminal) && count < 10; i++ {
				if d := terminal[i].Duration(); d > 0 {
					total += d
					count++
				}
			}
			if count > 0 {
				avg := total / time.Duration(count)
				latestDuration := latest.Duration()
				limit := avg + time.Duration(float64(avg)*float64(rule.DurationAlertPercent)/100)
				if latestDuration > limit {
					_, _, err = s.store.RaiseAlert(ctx, Alert{
						Fingerprint: slowFP, Kind: "backup_slow", Severity: "warning",
						MachineID: rule.MachineID, BackupID: rule.BackupID, BackupName: name, RunID: latest.ID,
						Title:  "Backup slower than usual: " + name,
						Detail: fmt.Sprintf("Latest run took %s versus a previous average of %s (threshold +%d%%).", durationShort(latestDuration), durationShort(avg), rule.DurationAlertPercent),
					}, now)
				} else {
					err = s.store.ResolveAlert(ctx, slowFP, now)
				}
			} else {
				err = s.store.ResolveAlert(ctx, slowFP, now)
			}
		} else {
			err = s.store.ResolveAlert(ctx, slowFP, now)
		}
		if err != nil {
			s.log.Warn("update slow-backup alert", "err", err)
		}
	}
}

func (s *Server) checkMachineAlerts(ctx context.Context, now time.Time) {
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.log.Warn("load machines for alert check", "err", err)
		return
	}
	connected := s.hub.ConnectedIDs()
	for _, m := range machines {
		if m.Status != StatusActive {
			continue
		}
		name := m.DisplayName()
		offlineFP := "machine:" + m.ID + ":offline"
		if !connected[m.ID] && m.LastSeenAt != nil && now.Sub(*m.LastSeenAt) > 15*time.Minute {
			_, _, _ = s.store.RaiseAlert(ctx, Alert{
				Fingerprint: offlineFP, Kind: "machine_offline", Severity: "warning", MachineID: m.ID,
				Title:  "Machine offline: " + name,
				Detail: fmt.Sprintf("No connection or report since %s.", m.LastSeenAt.UTC().Format(time.RFC3339)),
			}, now)
		} else {
			_ = s.store.ResolveAlert(ctx, offlineFP, now)
		}
		pausedFP := "machine:" + m.ID + ":reporting_paused"
		if m.ReportingState == "paused" {
			_, _, _ = s.store.RaiseAlert(ctx, Alert{
				Fingerprint: pausedFP, Kind: "reporting_paused", Severity: "warning", MachineID: m.ID,
				Title: "Reporting setup paused: " + name, Detail: m.SettingsError,
			}, now)
		} else {
			_ = s.store.ResolveAlert(ctx, pausedFP, now)
		}
		failedFP := "machine:" + m.ID + ":settings_failed"
		if m.SettingsError != "" && m.ReportingState != "paused" {
			_, _, _ = s.store.RaiseAlert(ctx, Alert{
				Fingerprint: failedFP, Kind: "settings_failed", Severity: "error", MachineID: m.ID,
				Title: "Settings rejected by " + name, Detail: m.SettingsError,
			}, now)
		} else {
			_ = s.store.ResolveAlert(ctx, failedFP, now)
		}
		// Forget console-started task ids once the matching run is terminal, or
		// after a day if Duplicati never reported it.
		if task := s.remoteTask(ctx, m.ID); task != nil {
			clear := now.Sub(task.StartedAt) > 24*time.Hour
			if !clear {
				runs, err := s.store.ListRuns(ctx, RunFilter{MachineID: m.ID, BackupID: task.BackupID, Limit: 1})
				if err == nil && len(runs) > 0 && runs[0].Terminal() && !runs[0].StartedAt.Before(task.StartedAt.Add(-time.Minute)) {
					clear = true
				}
			}
			if clear {
				_ = s.store.DeleteSetting(ctx, "remote_task."+m.ID)
			}
		}
	}
}

// syncAlertNotifications resolves global, machine and job notification
// settings once per alert, then queues deliveries for the channels that are
// enabled globally. Alerts with no matching channel are marked handled so
// enabling a channel later does not replay old incidents.
func (s *Server) syncAlertNotifications(ctx context.Context, now time.Time) {
	alerts, err := s.store.ListUnnotifiedAlerts(ctx, 100)
	if err != nil {
		s.log.Warn("load unnotified alerts", "err", err)
		return
	}
	if len(alerts) == 0 {
		return
	}
	n := s.notificationSettings(ctx)
	machines := s.machineLookup(ctx)
	webhooks, err := s.store.ListWebhooks(ctx)
	if err != nil {
		s.log.Warn("load webhooks for alert notifications", "err", err)
	}
	for _, a := range alerts {
		target, err := s.store.ResolveNotifyTarget(ctx, a.MachineID, a.BackupID)
		if err != nil {
			s.log.Warn("resolve notification target", "alert", a.ID, "err", err)
			continue
		}
		m := machines[a.MachineID]
		allowed := func(channel string) bool {
			return channelAllowsEvent(n, channel, m, a.MachineName, a.BackupID, a.BackupName)
		}
		if shouldNotifyLevel(target.Level, a.Severity) {
			eventKey := eventKeyForAlertKind(a.Kind)
			ntfy := n
			ntfy.NtfyTopic = target.NtfyTopic
			if ntfy.NtfyConfigured() && !s.channelPaused(ctx, "ntfy") && n.ChannelHasEvent("ntfy", eventKey) && allowed("ntfy") {
				if err := s.store.EnqueueDelivery(ctx, a.ID, "ntfy", ntfy.NtfyServer+"/"+ntfy.NtfyTopic, now); err != nil {
					s.log.Warn("queue ntfy delivery", "err", err)
				}
			}
			email := n
			email.SMTPTo = target.EmailTo
			if email.EmailConfigured() && !s.channelPaused(ctx, "email") && n.ChannelHasEvent("email", eventKey) && allowed("email") {
				if _, err := parseRecipients(email.SMTPTo); err == nil {
					if err := s.store.EnqueueDelivery(ctx, a.ID, "email", email.SMTPTo, now); err != nil {
						s.log.Warn("queue email delivery", "err", err)
					}
				} else {
					s.log.Warn("skipping email for invalid destination", "alert", a.ID, "err", err)
				}
			}
			for _, wh := range webhooks {
				channel := webhookChannelName(wh.ID)
				if !wh.Enabled || strings.TrimSpace(wh.URL) == "" || s.channelPaused(ctx, channel) ||
					!webhookHasEvent(wh, eventKey) || !webhookAllowsEvent(wh, m, a.MachineName, a.BackupID, a.BackupName) {
					continue
				}
				if err := s.store.EnqueueDelivery(ctx, a.ID, channel, maskedChannelTarget(wh.URL), now); err != nil {
					s.log.Warn("queue webhook delivery", "webhook", wh.ID, "err", err)
				}
			}
		}
		if err := s.store.MarkAlertNotified(ctx, a.ID, now); err != nil {
			s.log.Warn("mark alert notified", "err", err)
		}
	}
}

func (s *Server) syncCaseEventNotifications(ctx context.Context, now time.Time) {
	events, err := s.store.ListUnnotifiedCaseEvents(ctx, 50)
	if err != nil {
		s.log.Warn("load unnotified case events", "err", err)
		return
	}
	if len(events) == 0 {
		return
	}
	n := s.notificationSettings(ctx)
	machines := s.machineLookup(ctx)
	webhooks, err := s.store.ListWebhooks(ctx)
	if err != nil {
		s.log.Warn("load webhooks for case notifications", "err", err)
	}
	for _, env := range events {
		eventKey := ""
		switch env.Event.Kind {
		case caseOpened, caseReopened:
			eventKey = "alert.opened"
		case caseRepeated:
			eventKey = "alert.repeated"
		case caseResolvedKind:
			eventKey = "alert.resolved"
		}
		if eventKey == "" {
			_ = s.store.MarkCaseEventNotified(ctx, env.Event.ID, now)
			continue
		}
		// Acknowledged cases keep counting reports but send no alert.repeated
		// until the case is resolved and a later incident reopens it.
		if eventKey == "alert.repeated" && env.Case.AcknowledgedAt != nil && !env.Event.Time.Before(*env.Case.AcknowledgedAt) {
			_ = s.store.MarkCaseEventNotified(ctx, env.Event.ID, now)
			continue
		}
		severity := "warning"
		if eventKey == "alert.resolved" {
			severity = "info"
		}
		title := caseProblemLabel(env.Case.Problem) + ": " + defaultString(env.Case.BackupName, env.Case.BackupID)
		detail := env.Event.Detail
		if detail == "" {
			detail = env.Case.Title
		}
		sourceEventKey := caseEventSourceKey(env.Case.Problem, env.Event.Kind, env.Event.Source, env.Case.ResolvedReason)
		resolvedBy := ""
		if eventKey == "alert.resolved" {
			resolvedBy = resolvedByForReason(env.Case.ResolvedReason)
		}
		var openedAt *time.Time
		if !env.Case.OpenedAt.IsZero() {
			t := env.Case.OpenedAt
			openedAt = &t
		}
		enqueue := func(channel, target string) {
			if !n.ChannelHasEvent(channel, eventKey) || s.channelPaused(ctx, channel) ||
				!channelAllowsEvent(n, channel, machines[env.Case.MachineID], env.Case.MachineName, env.Case.BackupID, env.Case.BackupName) {
				return
			}
			if err := s.store.EnqueueEventDelivery(ctx, eventKey, channel, target, 0, env.Case.ID, env.Event.Incident,
				title, detail, severity, env.Case.MachineID, env.Case.MachineName, env.Case.BackupID,
				defaultString(env.Case.BackupName, env.Case.BackupID), env.Case.Problem, now,
				sourceEventKey, env.Event.SourceID, resolvedBy, openedAt); err != nil {
				s.log.Warn("queue case event delivery", "channel", channel, "err", err)
			}
		}
		if n.NtfyConfigured() {
			enqueue("ntfy", n.NtfyServer+"/"+n.NtfyTopic)
		}
		if n.EmailConfigured() {
			if _, err := parseRecipients(n.SMTPTo); err == nil {
				enqueue("email", n.SMTPTo)
			}
		}
		for _, wh := range webhooks {
			channel := webhookChannelName(wh.ID)
			if !wh.Enabled || strings.TrimSpace(wh.URL) == "" || s.channelPaused(ctx, channel) ||
				!webhookHasEvent(wh, eventKey) ||
				!webhookAllowsEvent(wh, machines[env.Case.MachineID], env.Case.MachineName, env.Case.BackupID, env.Case.BackupName) {
				continue
			}
			if err := s.store.EnqueueEventDelivery(ctx, eventKey, channel, maskedChannelTarget(wh.URL), 0, env.Case.ID, env.Event.Incident,
				title, detail, severity, env.Case.MachineID, env.Case.MachineName, env.Case.BackupID,
				defaultString(env.Case.BackupName, env.Case.BackupID), env.Case.Problem, now,
				sourceEventKey, env.Event.SourceID, resolvedBy, openedAt); err != nil {
				s.log.Warn("queue case webhook delivery", "webhook", wh.ID, "err", err)
			}
		}
		_ = s.store.MarkCaseEventNotified(ctx, env.Event.ID, now)
	}
}

func renderNotificationTemplate(tmpl string, msg notificationPayload) string {
	if strings.TrimSpace(tmpl) == "" {
		return tmpl
	}
	repl := map[string]string{
		"{{title}}":    msg.Title,
		"{{detail}}":   msg.Detail,
		"{{machine}}":  msg.Machine,
		"{{backup}}":   msg.Backup,
		"{{severity}}": msg.Severity,
		"{{event}}":    msg.Event,
		"{{alert_id}}": strconv.FormatInt(msg.AlertID, 10),
		"{{date}}":     msg.Timestamp.UTC().Format("2006-01-02"),
		"{{time}}":     msg.Timestamp.UTC().Format("15:04"),
	}
	for k, v := range repl {
		tmpl = strings.ReplaceAll(tmpl, k, v)
	}
	return tmpl
}

func applyNotificationTemplates(n NotificationSettings, channel string, msg notificationPayload) notificationPayload {
	titleT := strings.TrimSpace(n.TitleTemplate)
	bodyT := strings.TrimSpace(n.BodyTemplate)
	if n.ChannelTitles != nil {
		if v := strings.TrimSpace(n.ChannelTitles[channel]); v != "" {
			titleT = v
		}
	}
	if n.ChannelBodies != nil {
		if v := strings.TrimSpace(n.ChannelBodies[channel]); v != "" {
			bodyT = v
		}
	}
	if titleT == "" && bodyT == "" {
		return msg
	}
	base := msg
	if titleT != "" {
		msg.Title = renderNotificationTemplate(titleT, base)
	}
	if bodyT != "" {
		msg.Detail = renderNotificationTemplate(bodyT, base)
	}
	return msg
}

func (s *Server) processDeliveries(ctx context.Context, now time.Time) {
	due, err := s.store.DueDeliveries(ctx, now, 20)
	if err != nil {
		s.log.Warn("load due notifications", "err", err)
		return
	}
	if len(due) == 0 {
		return
	}
	n := s.notificationSettings(ctx)
	for _, d := range due {
		if !validDeliveryChannel(d.Channel) {
			_ = s.store.DeliveryFailed(ctx, d.ID, "unknown channel", now, 3)
			continue
		}
		if s.channelPaused(ctx, d.Channel) {
			continue
		}
		// Claim the row before the network call so a slow receiver cannot make
		// another maintenance pass send the same notification twice.
		if !s.claimDelivery(d.ID) {
			continue
		}
		orgID, orgName, rootOrgID := DefaultOrganizationID, "DupliConsole", DefaultOrganizationID
		if d.MachineID != "" {
			if m, err := s.store.GetMachine(ctx, d.MachineID); err == nil {
				if o, root, err := s.store.OrganizationContext(ctx, machineOrganizationID(m)); err == nil {
					orgID, orgName, rootOrgID = o.ID, o.Name, root
				}
			}
		}
		payload := notificationPayload{
			Event: d.Event, Severity: d.Severity, Title: d.AlertTitle, Detail: d.AlertDetail,
			Machine: d.MachineName, Backup: d.BackupName, AlertID: d.AlertID, Timestamp: d.CreatedAt,
			DeliveryID: fmt.Sprintf("del_%d", d.ID),
			MachineID:  d.MachineID, BackupID: d.BackupID, Kind: d.Kind,
			CaseID: d.CaseID, Incident: d.Incident,
			SourceEventKey: d.SourceEventKey, SourceID: d.SourceID, ResolvedBy: d.ResolvedBy, OpenedAt: d.OpenedAt,
			OrganizationID: orgID, OrganizationName: orgName, RootOrganizationID: rootOrgID,
		}
		err := s.sendNotification(ctx, d.Channel, n, applyNotificationTemplates(n, d.Channel, payload))
		if err != nil {
			s.log.Warn("notification delivery failed", "channel", d.Channel, "err", err)
			_ = s.store.DeliveryFailed(ctx, d.ID, err.Error(), now, 3)
			if failed, ferr := s.store.ConsecutiveFailedDeliveries(ctx, d.Channel, 10); ferr == nil && failed >= 10 {
				s.setChannelPaused(ctx, d.Channel, true, now, "10 deliveries failed in a row")
			}
		} else {
			_ = s.store.DeliverySent(ctx, d.ID, now)
			if s.channelPaused(ctx, d.Channel) {
				s.setChannelPaused(ctx, d.Channel, false, now, "Delivery succeeded")
			}
		}
		s.releaseDelivery(d.ID)
	}
}

func (s *Server) claimDelivery(id int64) bool {
	s.deliveryMu.Lock()
	defer s.deliveryMu.Unlock()
	if s.delivering == nil {
		s.delivering = map[int64]bool{}
	}
	if s.delivering[id] {
		return false
	}
	s.delivering[id] = true
	return true
}

func (s *Server) releaseDelivery(id int64) {
	s.deliveryMu.Lock()
	delete(s.delivering, id)
	s.deliveryMu.Unlock()
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

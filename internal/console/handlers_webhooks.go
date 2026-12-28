package console

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	webhookHeaderNamePattern  = regexp.MustCompile(`^[A-Za-z0-9-]{1,100}$`)
	webhookPlaceholderPattern = regexp.MustCompile(`\{\{[a-z0-9_]+\}\}`)
)

type webhookView struct {
	ID             int64
	Name           string
	Preset         string
	URLDisplay     string
	BodyTemplate   string
	Enabled        bool
	Events         string
	FilterMachines string
	FilterBackups  string
	FilterTags     string
	HeaderNames    string
	HeadersSaved   bool
	Paused         bool
	SelectedEvents map[string]bool
	CreatedAt      time.Time
}

func toWebhookView(wh Webhook, paused bool) webhookView {
	selected := map[string]bool{}
	for _, key := range notificationEventKeys {
		selected[key] = webhookHasEvent(wh, key)
	}
	return webhookView{
		ID: wh.ID, Name: wh.Name, Preset: wh.Preset, URLDisplay: maskedChannelTarget(wh.URL),
		BodyTemplate: wh.BodyTemplate, Enabled: wh.Enabled, Events: wh.Events,
		FilterMachines: wh.FilterMachines, FilterBackups: wh.FilterBackups, FilterTags: wh.FilterTags,
		HeaderNames: strings.Join(sortedHeaderNames(wh.Headers), ", "), HeadersSaved: len(wh.Headers) > 0,
		Paused: paused, SelectedEvents: selected, CreatedAt: wh.CreatedAt,
	}
}

func parseWebhookHeaders(raw string) (map[string]string, error) {
	out := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, errors.New("header must use Name: Value")
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if !webhookHeaderNamePattern.MatchString(name) || value == "" || len(value) > 4000 {
			return nil, errors.New("invalid header name or value")
		}
		switch strings.ToLower(name) {
		case "host", "content-length", "transfer-encoding", "connection":
			return nil, errors.New("reserved header name")
		}
		if len(out) >= 50 {
			return nil, errors.New("too many headers")
		}
		out[http.CanonicalHeaderKey(name)] = value
	}
	return out, nil
}

func normalizeWebhookEvents(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" || strings.EqualFold(raw, "all") {
		return "", true
	}
	if strings.EqualFold(raw, "none") {
		return "none", true
	}
	valid := map[string]bool{}
	for _, key := range notificationEventKeys {
		valid[key] = true
	}
	selected := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		key := strings.TrimSpace(part)
		if key == "" {
			continue
		}
		if !valid[key] {
			return "", false
		}
		selected[key] = true
	}
	var out []string
	for _, key := range notificationEventKeys {
		if selected[key] {
			out = append(out, key)
		}
	}
	if len(out) == 0 {
		return "", false
	}
	return strings.Join(out, ","), true
}

func webhookEventsFromForm(r *http.Request, existing *Webhook) (string, bool) {
	values := r.PostForm["webhook_events"]
	if r.PostForm.Get("webhook_events_present") == "1" {
		valid := map[string]bool{}
		for _, key := range notificationEventKeys {
			valid[key] = true
		}
		selected := map[string]bool{}
		for _, raw := range values {
			key := strings.TrimSpace(raw)
			if key == "" {
				continue
			}
			if !valid[key] {
				return "", false
			}
			selected[key] = true
		}
		if len(selected) == 0 {
			return "none", true
		}
		if len(selected) == len(notificationEventKeys) {
			return "", true
		}
		var out []string
		for _, key := range notificationEventKeys {
			if selected[key] {
				out = append(out, key)
			}
		}
		return strings.Join(out, ","), true
	}
	if len(values) == 0 {
		if existing != nil {
			return existing.Events, true
		}
		return "", true
	}
	return normalizeWebhookEvents(strings.Join(values, ","))
}

func webhookHasEvent(wh Webhook, eventKey string) bool {
	raw := strings.TrimSpace(wh.Events)
	if raw == "" || raw == "*" || strings.EqualFold(raw, "all") {
		return true
	}
	if strings.EqualFold(raw, "none") {
		return false
	}
	for _, part := range strings.Split(raw, ",") {
		if strings.TrimSpace(part) == eventKey {
			return true
		}
	}
	return false
}

func webhookAllowsEvent(wh Webhook, m *Machine, machineName, backupID, backupName string) bool {
	filter := ChannelFilter{Machines: wh.FilterMachines, Backups: wh.FilterBackups, Tags: wh.FilterTags}
	if strings.TrimSpace(filter.Machines) == "" && strings.TrimSpace(filter.Backups) == "" && strings.TrimSpace(filter.Tags) == "" {
		return true
	}
	refs, tags := machineFilterRefs(m, machineName)
	return filter.Matches(refs, []string{backupID, backupName}, tags)
}

func webhookDefaultTemplateHint(preset string) string {
	switch preset {
	case "slack":
		return `{"text":"{{title}}\n{{detail}}"}`
	case "discord":
		return `{"content":"{{title}}\n{{detail}}"}`
	default:
		return `{"event":"{{event}}","title":"{{title}}","detail":"{{detail}}","machine":"{{machine}}","backup":"{{backup}}"}`
	}
}

func sampleWebhookMessage() notificationPayload {
	now := time.Now().UTC()
	return notificationPayload{
		Event: "test", Severity: "info", Title: "DupliConsole test notification",
		Detail: "If you can read this, the webhook is configured.", Machine: "Test machine",
		Backup: "Test backup", MachineID: "machine-test", BackupID: "backup-test",
		Timestamp: now, OrganizationID: DefaultOrganizationID, OrganizationName: "DupliConsole", RootOrganizationID: DefaultOrganizationID,
	}
}

func jsonEscapedValue(v string) string {
	b, _ := json.Marshal(v)
	if len(b) < 2 {
		return ""
	}
	return string(b[1 : len(b)-1])
}

func webhookPayloadEventKey(msg notificationPayload) string {
	if msg.Event != "" && msg.Event != "alert" {
		return msg.Event
	}
	if msg.Kind != "" {
		return eventKeyForAlertKind(msg.Kind)
	}
	return msg.Event
}

func renderWebhookTemplate(tmpl string, msg notificationPayload, structured map[string]any, base string) ([]byte, error) {
	structuredJSON, err := json.Marshal(structured)
	if err != nil {
		return nil, err
	}
	consoleURL := strings.TrimRight(base, "/") + "/alerts"
	if msg.CaseID > 0 {
		consoleURL = strings.TrimRight(base, "/") + "/cases/" + strconv.FormatInt(msg.CaseID, 10)
	}
	repl := map[string]string{
		"{{title}}":                jsonEscapedValue(msg.Title),
		"{{detail}}":               jsonEscapedValue(msg.Detail),
		"{{event}}":                jsonEscapedValue(msg.Event),
		"{{event_key}}":            jsonEscapedValue(webhookPayloadEventKey(msg)),
		"{{severity}}":             jsonEscapedValue(msg.Severity),
		"{{machine}}":              jsonEscapedValue(msg.Machine),
		"{{backup}}":               jsonEscapedValue(msg.Backup),
		"{{machine_id}}":           jsonEscapedValue(msg.MachineID),
		"{{backup_id}}":            jsonEscapedValue(msg.BackupID),
		"{{kind}}":                 jsonEscapedValue(msg.Kind),
		"{{alert_id}}":             strconv.FormatInt(msg.AlertID, 10),
		"{{case_id}}":              strconv.FormatInt(msg.CaseID, 10),
		"{{incident}}":             strconv.Itoa(msg.Incident),
		"{{source_event_key}}":     jsonEscapedValue(msg.SourceEventKey),
		"{{source_id}}":            jsonEscapedValue(msg.SourceID),
		"{{resolved_by}}":          jsonEscapedValue(msg.ResolvedBy),
		"{{organization}}":         jsonEscapedValue(defaultString(msg.OrganizationName, "DupliConsole")),
		"{{organization_id}}":      jsonEscapedValue(defaultString(msg.OrganizationID, DefaultOrganizationID)),
		"{{organization_name}}":    jsonEscapedValue(defaultString(msg.OrganizationName, "DupliConsole")),
		"{{root_organization_id}}": jsonEscapedValue(defaultString(msg.RootOrganizationID, DefaultOrganizationID)),
		"{{timestamp}}":            jsonEscapedValue(msg.Timestamp.UTC().Format(time.RFC3339)),
		"{{date}}":                 jsonEscapedValue(msg.Timestamp.UTC().Format("2006-01-02")),
		"{{time}}":                 jsonEscapedValue(msg.Timestamp.UTC().Format("15:04")),
		"{{console_url}}":          jsonEscapedValue(consoleURL),
		"{{delivery_id}}":          jsonEscapedValue(msg.DeliveryID),
		"{{webhook_id}}":           jsonEscapedValue(msg.DeliveryID),
		"{{json}}":                 string(structuredJSON),
	}
	unknown := ""
	out := webhookPlaceholderPattern.ReplaceAllStringFunc(tmpl, func(token string) string {
		if v, ok := repl[token]; ok {
			return v
		}
		if unknown == "" {
			unknown = token
		}
		return token
	})
	if unknown != "" {
		return nil, fmt.Errorf("unknown webhook body placeholder %s", unknown)
	}
	if !json.Valid([]byte(out)) {
		return nil, errors.New("webhook body template did not render to valid JSON")
	}
	return []byte(out), nil
}

func renderWebhookBody(s *Server, wh Webhook, msg notificationPayload) ([]byte, error) {
	structured := structuredWebhookPayload(s, msg)
	if strings.TrimSpace(wh.BodyTemplate) == "" {
		switch wh.Preset {
		case "slack":
			return json.Marshal(map[string]string{"text": msg.Title + "\n" + msg.Detail})
		case "discord":
			return json.Marshal(map[string]string{"content": msg.Title + "\n" + msg.Detail})
		default:
			return json.Marshal(structured)
		}
	}
	return renderWebhookTemplate(wh.BodyTemplate, msg, structured, s.cfg.BaseURL)
}

func (s *Server) sendCustomWebhook(ctx context.Context, wh Webhook, n NotificationSettings, msg notificationPayload) error {
	u, err := validateOutboundURL(wh.URL)
	if err != nil {
		return err
	}
	body, err := renderWebhookBody(s, wh, msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "DupliConsole/0.1")
	req.Header.Set("X-DupliConsole-Webhook", strconv.FormatInt(wh.ID, 10))
	req.Header.Set("X-DupliConsole-Event", msg.Event)
	deliveryID := strings.TrimSpace(msg.DeliveryID)
	if deliveryID == "" {
		deliveryID = "del_test"
	}
	req.Header.Set("X-Duplicati-Event", msg.Event)
	req.Header.Set("X-Duplicati-Delivery", deliveryID)
	if n.WebhookSecret != "" {
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		official := hmac.New(sha256.New, []byte(n.WebhookSecret))
		official.Write([]byte(timestamp + "."))
		official.Write(body)
		req.Header.Set("X-Duplicati-Signature", "t="+timestamp+",v1="+hex.EncodeToString(official.Sum(nil)))
		mac := hmac.New(sha256.New, []byte(n.WebhookSecret))
		mac.Write(body)
		req.Header.Set("X-DupliConsole-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	for name, value := range wh.Headers {
		req.Header.Set(name, value)
	}
	resp, err := outboundClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func cleanWebhookPreset(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "slack":
		return "slack"
	case "discord":
		return "discord"
	default:
		return "generic"
	}
}

func (s *Server) parseWebhookForm(r *http.Request, existing *Webhook) (Webhook, error) {
	wh := Webhook{}
	if existing != nil {
		wh = *existing
	}
	wh.Name = cleanField(r.PostForm.Get("webhook_name"), 80)
	if wh.Name == "" {
		return Webhook{}, errors.New("webhook name is required")
	}
	wh.Preset = cleanWebhookPreset(r.PostForm.Get("webhook_preset"))
	rawURL := strings.TrimSpace(r.PostForm.Get("webhook_url"))
	if rawURL != "" {
		if _, err := validateOutboundURL(rawURL); err != nil {
			return Webhook{}, err
		}
		wh.URL = rawURL
	} else if strings.TrimSpace(wh.URL) == "" {
		return Webhook{}, errors.New("webhook URL is required")
	}
	wh.Enabled = r.PostForm.Get("webhook_enabled") == "1"
	events, ok := webhookEventsFromForm(r, existing)
	if !ok {
		return Webhook{}, errors.New("invalid webhook event subscription")
	}
	wh.Events = events
	wh.FilterMachines = normalizeChannelFilterInput(r.PostForm.Get("webhook_filter_machines"))
	wh.FilterBackups = normalizeChannelFilterInput(r.PostForm.Get("webhook_filter_backups"))
	wh.FilterTags = normalizeChannelFilterInput(r.PostForm.Get("webhook_filter_tags"))
	body := strings.TrimSpace(r.PostForm.Get("webhook_body_template"))
	if len(body) > 10000 {
		return Webhook{}, errors.New("webhook body template is too large")
	}
	if body != "" {
		msg := sampleWebhookMessage()
		if _, err := renderWebhookTemplate(body, msg, structuredWebhookPayload(s, msg), s.cfg.BaseURL); err != nil {
			return Webhook{}, err
		}
	}
	wh.BodyTemplate = body
	if r.PostForm.Get("webhook_clear_headers") == "1" {
		wh.Headers = map[string]string{}
	} else if rawHeaders := r.PostForm.Get("webhook_headers"); strings.TrimSpace(rawHeaders) != "" {
		headers, err := parseWebhookHeaders(rawHeaders)
		if err != nil {
			return Webhook{}, err
		}
		wh.Headers = headers
	} else if existing == nil {
		wh.Headers = map[string]string{}
	}
	return wh, nil
}

func (s *Server) handleWebhookCreate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	wh, err := s.parseWebhookForm(r, nil)
	if err != nil {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"webhook_invalid"}})
		return
	}
	now := time.Now().UTC()
	created, err := s.store.CreateWebhook(ctx, wh, now)
	if err != nil {
		s.log.Warn("create webhook", "err", err)
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"webhook_invalid"}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Webhook created: "+created.Name, now)
	s.redirect(w, r, "/settings#webhooks", map[string][]string{"ok": {"webhook_saved"}})
}

func (s *Server) handleWebhookUpdate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"not_found"}})
		return
	}
	existing, err := s.store.GetWebhook(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "webhook", err)
		return
	}
	wh, err := s.parseWebhookForm(r, &existing)
	if err != nil {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"webhook_invalid"}})
		return
	}
	if err := s.store.UpdateWebhook(ctx, wh, time.Now().UTC()); err != nil {
		s.log.Warn("update webhook", "webhook", id, "err", err)
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"webhook_invalid"}})
		return
	}
	s.setChannelPaused(ctx, webhookChannelName(id), false, time.Now().UTC(), "Settings saved")
	_ = s.store.AddEvent(ctx, "info", "security", "", "Webhook updated: "+wh.Name, time.Now().UTC())
	s.redirect(w, r, "/settings#webhooks", map[string][]string{"ok": {"webhook_saved"}})
}

func (s *Server) handleWebhookDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.store.DeleteWebhook(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		http.Error(w, "could not delete webhook", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Webhook deleted", time.Now().UTC())
	s.redirect(w, r, "/settings#webhooks", map[string][]string{"ok": {"webhook_deleted"}})
}

func (s *Server) handleWebhookTest(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"not_found"}})
		return
	}
	wh, err := s.store.GetWebhook(ctx, id)
	if err != nil {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"not_found"}})
		return
	}
	n := s.notificationSettings(ctx)
	msg := applyNotificationTemplates(n, webhookChannelName(wh.ID), sampleWebhookMessage())
	if err := s.sendCustomWebhook(ctx, wh, n, msg); err != nil {
		s.log.Warn("webhook test failed", "webhook", id, "err", err)
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"notify_test"}})
		return
	}
	s.setChannelPaused(ctx, webhookChannelName(wh.ID), false, time.Now().UTC(), "Test succeeded")
	s.redirect(w, r, "/settings#webhooks", map[string][]string{"ok": {"notify_test"}})
}

func (s *Server) handleWebhookResume(w http.ResponseWriter, r *http.Request, _ Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"not_found"}})
		return
	}
	if _, err := s.store.GetWebhook(r.Context(), id); err != nil {
		s.redirect(w, r, "/settings#webhooks", map[string][]string{"err": {"not_found"}})
		return
	}
	s.setChannelPaused(r.Context(), webhookChannelName(id), false, time.Now().UTC(), "Resumed by administrator")
	s.redirect(w, r, "/settings#webhooks", map[string][]string{"ok": {"channel_resumed"}})
}

// migrateLegacyWebhooks turns the old single Webhook/Slack/Discord settings
// into editable webhook rows once, preserving existing installs on upgrade.
func (s *Server) migrateLegacyWebhooks(ctx context.Context) error {
	if v, ok, _ := s.store.GetSetting(ctx, "migration.webhooks"); ok && v == "1" {
		return nil
	}
	existing, err := s.store.ListWebhooks(ctx)
	if err != nil {
		return err
	}
	if len(existing) == 0 {
		now := time.Now().UTC()
		legacy := []struct {
			name, preset, channel, urlKey string
			secret                        bool
		}{
			{"Webhook", "generic", "webhook", "notify.webhook.url", false},
			{"Slack", "slack", "slack", "notify.slack.webhook_url", true},
			{"Discord", "discord", "discord", "notify.discord.webhook_url", true},
		}
		for _, item := range legacy {
			rawURL := strings.TrimSpace(s.stringSetting(ctx, item.urlKey))
			if item.secret {
				if plain, err := s.getSecretSetting(ctx, item.urlKey); err == nil {
					rawURL = strings.TrimSpace(plain)
				}
			}
			if rawURL == "" {
				continue
			}
			bodyTemplate := ""
			if item.channel == "webhook" {
				if strings.EqualFold(strings.TrimSpace(s.stringSetting(ctx, "notify.webhook.format")), "legacy") {
					bodyTemplate = `{"event":"{{event}}","severity":"{{severity}}","title":"{{title}}","detail":"{{detail}}","machine":"{{machine}}","backup":"{{backup}}","alertId":{{alert_id}},"timestamp":"{{timestamp}}"}`
				}
			} else {
				titleT := strings.TrimSpace(s.stringSetting(ctx, "notify."+item.channel+".title_template"))
				bodyT := strings.TrimSpace(s.stringSetting(ctx, "notify."+item.channel+".body_template"))
				if titleT != "" || bodyT != "" {
					if titleT == "" {
						titleT = "{{title}}"
					}
					if bodyT == "" {
						bodyT = "{{detail}}"
					}
					key := "text"
					if item.channel == "discord" {
						key = "content"
					}
					bodyTemplate = `{"` + key + `":"` + jsonEscapedValue(titleT+"\n"+bodyT) + `"}`
				}
			}
			wh := Webhook{
				Name: item.name, Preset: item.preset, URL: rawURL,
				Headers: map[string]string{}, Enabled: s.boolSetting(ctx, "notify."+item.channel+".enabled"),
				BodyTemplate:   bodyTemplate,
				Events:         s.stringSetting(ctx, "notify."+item.channel+".events"),
				FilterMachines: normalizeChannelFilterInput(s.stringSetting(ctx, "notify."+item.channel+".filter.machines")),
				FilterBackups:  normalizeChannelFilterInput(s.stringSetting(ctx, "notify."+item.channel+".filter.backups")),
				FilterTags:     normalizeChannelFilterInput(s.stringSetting(ctx, "notify."+item.channel+".filter.tags")),
			}
			if _, err := s.store.CreateWebhook(ctx, wh, now); err != nil {
				return err
			}
		}
	}
	return s.store.SetSetting(ctx, "migration.webhooks", "1")
}

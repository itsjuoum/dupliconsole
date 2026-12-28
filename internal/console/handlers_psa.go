package console

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type psaSettingsView struct {
	Enabled             bool
	ProviderName        string
	URL                 string
	TokenSaved          bool
	CallbackURL         string
	CallbackSecretSaved bool
}

func (s *Server) psaSettings(ctx context.Context) psaSettingsView {
	settings := psaSettingsView{
		Enabled:      s.boolSetting(ctx, "psa.enabled"),
		ProviderName: defaultString(s.stringSetting(ctx, "psa.provider_name"), "PSA webhook"),
		URL:          s.stringSetting(ctx, "psa.url"),
	}
	if token, _ := s.getSecretSetting(ctx, "psa.token"); token != "" {
		settings.TokenSaved = true
	}
	if secret, _ := s.getSecretSetting(ctx, "psa.callback_secret"); secret != "" {
		settings.CallbackSecretSaved = true
	}
	return settings
}

func (s *Server) handlePSASettings(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	enabled := r.PostForm.Get("psa_enabled") == "1"
	providerName := cleanField(r.PostForm.Get("psa_provider_name"), 80)
	if providerName == "" {
		providerName = "PSA webhook"
	}
	urlValue := strings.TrimSpace(r.PostForm.Get("psa_url"))
	if urlValue != "" {
		if _, err := validateOutboundURL(urlValue); err != nil {
			s.redirect(w, r, "/settings#psa", map[string][]string{"err": {"psa_invalid"}})
			return
		}
	}
	if enabled && urlValue == "" {
		s.redirect(w, r, "/settings#psa", map[string][]string{"err": {"psa_invalid"}})
		return
	}
	now := time.Now().UTC()
	for k, v := range map[string]string{
		"psa.enabled":       boolText(enabled),
		"psa.provider_name": providerName,
		"psa.url":           urlValue,
	} {
		if err := s.store.SetSetting(ctx, k, v); err != nil {
			s.pageLoadError(w, r, "save psa settings", err)
			return
		}
	}
	if token := strings.TrimSpace(r.PostForm.Get("psa_token")); token != "" {
		if err := s.setSecretSetting(ctx, "psa.token", token); err != nil {
			s.pageLoadError(w, r, "save psa token", err)
			return
		}
	}
	if secret := strings.TrimSpace(r.PostForm.Get("psa_callback_secret")); secret != "" {
		if len(secret) > 500 {
			s.redirect(w, r, "/settings#psa", map[string][]string{"err": {"psa_invalid"}})
			return
		}
		if err := s.setSecretSetting(ctx, "psa.callback_secret", secret); err != nil {
			s.pageLoadError(w, r, "save psa callback secret", err)
			return
		}
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", "PSA ticketing settings updated", now)
	s.redirect(w, r, "/settings#psa", map[string][]string{"ok": {"psa_saved"}})
}

// handlePSACallback accepts inbound ticket-closed/acknowledged callbacks from a
// PSA bridge. A valid X-PSA-Secret header (or bearer token) is required.
func (s *Server) handlePSACallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	secret, _ := s.getSecretSetting(ctx, "psa.callback_secret")
	if secret == "" {
		writeIntegrationError(w, http.StatusUnauthorized, "PSA callback secret is not configured")
		return
	}
	provided := strings.TrimSpace(r.Header.Get("X-PSA-Secret"))
	if provided == "" {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
	}
	if subtle.ConstantTimeCompare([]byte(provided), []byte(secret)) != 1 {
		writeIntegrationError(w, http.StatusUnauthorized, "invalid PSA callback secret")
		return
	}
	body, err := readBounded(w, r, 64<<10)
	if err != nil {
		writeIntegrationError(w, http.StatusBadRequest, "request body is missing or too large")
		return
	}
	var req struct {
		Event           string `json:"event"`
		TicketRef       string `json:"ticketRef"`
		TicketReference string `json:"ticket_reference"`
		TicketID        string `json:"ticketId"`
		Reference       string `json:"reference"`
		AlertCaseID     string `json:"alertCaseId"`
		Note            string `json:"note"`
	}
	if len(bytes.TrimSpace(body)) == 0 || json.Unmarshal(body, &req) != nil {
		writeIntegrationError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	event := strings.ToLower(strings.TrimSpace(req.Event))
	switch event {
	case "ticket.closed", "ticket.close", "ticket.acknowledged", "ticket.ack", "case.acknowledged":
	case "ticket.comment", "ticket.updated":
		writeJSON(w, http.StatusOK, map[string]any{"status": "ignored", "event": event})
		return
	default:
		writeIntegrationError(w, http.StatusBadRequest, "unsupported PSA event")
		return
	}
	ticketRef := firstNonEmpty(req.TicketRef, req.TicketReference, req.TicketID, req.Reference)
	var c AlertCase
	if rawID := strings.TrimPrefix(strings.TrimSpace(req.AlertCaseID), "alc_"); rawID != "" {
		id, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil || id <= 0 {
			writeIntegrationError(w, http.StatusBadRequest, "invalid alertCaseId")
			return
		}
		c, err = s.store.GetCase(ctx, id)
		if err != nil {
			writeIntegrationError(w, http.StatusNotFound, "alert case not found")
			return
		}
	} else if ticketRef != "" {
		c, err = s.store.GetCaseByTicketRef(ctx, ticketRef)
		if err != nil {
			writeIntegrationError(w, http.StatusNotFound, "alert case not found for ticket")
			return
		}
	} else {
		writeIntegrationError(w, http.StatusBadRequest, "alertCaseId or ticketRef is required")
		return
	}
	ref := defaultString(ticketRef, c.TicketRef)
	now := time.Now().UTC()
	if err := s.store.AcknowledgeCase(ctx, c.ID, "Ticket", ref, now); err != nil {
		writeIntegrationError(w, http.StatusNotFound, "alert case not found")
		return
	}
	_ = s.store.AddEvent(ctx, "info", "alert", c.MachineID, fmt.Sprintf("Alert case #%d acknowledged by PSA callback for ticket %s", c.ID, defaultString(ref, "unknown")), now)
	if updated, err := s.store.GetCase(ctx, c.ID); err == nil {
		c = updated
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": c.Status, "alertCaseId": fmt.Sprintf("alc_%d", c.ID), "ticketRef": defaultString(c.TicketRef, ref),
		"acknowledgedBy": c.AcknowledgedBy, "acknowledgedReference": c.AcknowledgedRef, "event": event,
	})
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func (s *Server) syncPSACaseEvents(ctx context.Context, now time.Time) {
	settings := s.psaSettings(ctx)
	if !settings.Enabled || strings.TrimSpace(settings.URL) == "" {
		return
	}
	events, err := s.store.ListUnqueuedPSACaseEvents(ctx, 100)
	if err != nil {
		s.log.Warn("load psa case events", "err", err)
		return
	}
	for _, ev := range events {
		eventKey := "ticket.create"
		switch ev.Kind {
		case caseRepeated:
			eventKey = "ticket.comment"
		case caseResolvedKind:
			eventKey = "ticket.close"
		}
		status := "pending"
		if eventKey == "ticket.comment" && ev.AckedAt != nil && !ev.Time.Before(*ev.AckedAt) {
			status = "skipped"
		}
		if err := s.store.EnqueuePSATicketEvent(ctx, ev, eventKey, status, now); err != nil {
			s.log.Warn("queue psa ticket event", "err", err)
		}
	}
}

func (s *Server) processPSATicketEvents(ctx context.Context, now time.Time) {
	settings := s.psaSettings(ctx)
	if !settings.Enabled || strings.TrimSpace(settings.URL) == "" {
		return
	}
	due, err := s.store.DuePSATicketEvents(ctx, now, 20)
	if err != nil {
		s.log.Warn("load psa ticket events", "err", err)
		return
	}
	for _, pe := range due {
		c, err := s.store.GetCase(ctx, pe.CaseID)
		if err != nil {
			_ = s.store.FailPSATicketEvent(ctx, pe.ID, "case not found", now, 3)
			continue
		}
		payload := buildPSATicketPayload(pe, c, settings, s.cfg.BaseURL)
		ref, link, err := s.sendPSATicket(ctx, settings, pe, payload)
		if err != nil {
			s.log.Warn("psa ticket delivery failed", "case", pe.CaseID, "event", pe.EventKey, "err", err)
			_ = s.store.FailPSATicketEvent(ctx, pe.ID, err.Error(), now, 3)
			continue
		}
		if pe.EventKey == "ticket.create" && (ref != "" || link != "") {
			if err := s.store.SetCaseTicket(ctx, c.ID, settings.ProviderName, ref, link, now); err != nil {
				s.log.Warn("save psa ticket reference", "case", c.ID, "err", err)
			}
		}
		if err := s.store.MarkPSATicketEventSent(ctx, pe.ID, now); err != nil {
			s.log.Warn("mark psa ticket event sent", "err", err)
		}
	}
}

func buildPSATicketPayload(pe PSATicketEvent, c AlertCase, settings psaSettingsView, base string) map[string]any {
	var sourceKey, sourceID any
	if pe.SourceEventKey != "" {
		sourceKey = pe.SourceEventKey
	}
	if pe.SourceID != "" {
		sourceID = pe.SourceID
	}
	var ticketRef, ticketURL any
	if c.TicketRef != "" {
		ticketRef = c.TicketRef
	}
	if c.TicketURL != "" {
		ticketURL = c.TicketURL
	}
	var resolvedBy, resolvedReason any
	if c.Status == CaseResolved {
		resolvedBy = integrationResolvedBy(c.ResolvedReason)
		resolvedReason = c.ResolvedReason
	}
	base = strings.TrimRight(base, "/")
	payload := map[string]any{
		"provider":       "generic-webhook",
		"providerName":   settings.ProviderName,
		"event":          pe.EventKey,
		"alertCaseId":    fmt.Sprintf("alc_%d", c.ID),
		"caseId":         c.ID,
		"incident":       c.Incident,
		"kind":           integrationCaseKind(c.Problem),
		"problem":        c.Problem,
		"title":          c.Title,
		"status":         c.Status,
		"machineId":      c.MachineID,
		"machineName":    c.MachineName,
		"backupId":       c.BackupID,
		"backupName":     c.BackupName,
		"ticketRef":      ticketRef,
		"ticketUrl":      ticketURL,
		"openedAt":       c.OpenedAt.UTC().Format(time.RFC3339),
		"occurrences":    c.Reports,
		"occurredAt":     pe.Time.UTC().Format(time.RFC3339),
		"sourceEventKey": sourceKey,
		"sourceId":       sourceID,
		"resolvedBy":     resolvedBy,
		"resolvedReason": resolvedReason,
		"detail":         pe.Detail,
		"consoleUrl":     base + "/cases/" + strconv.FormatInt(c.ID, 10),
	}
	return payload
}

func (s *Server) sendPSATicket(ctx context.Context, settings psaSettingsView, pe PSATicketEvent, payload map[string]any) (string, string, error) {
	u, err := validateOutboundURL(settings.URL)
	if err != nil {
		return "", "", err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "DupliConsole/0.1")
	req.Header.Set("X-PSA-Event", pe.EventKey)
	if token, _ := s.getSecretSetting(ctx, "psa.token"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := outboundClient().Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("PSA webhook returned HTTP %d", resp.StatusCode)
	}
	ref, link := parsePSATicketResponse(respBody)
	return ref, link, nil
}

func parsePSATicketResponse(body []byte) (ref, link string) {
	if len(bytes.TrimSpace(body)) == 0 {
		return "", ""
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return "", ""
	}
	valueString := func(v any) string {
		switch x := v.(type) {
		case string:
			return strings.TrimSpace(x)
		case json.Number:
			return x.String()
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64)
		case int64:
			return strconv.FormatInt(x, 10)
		}
		return ""
	}
	for _, key := range []string{"ticketRef", "ticket_reference", "reference", "ticketId", "ticket_id", "key", "id"} {
		if ref == "" {
			ref = valueString(obj[key])
		}
	}
	for _, key := range []string{"ticketUrl", "ticket_url", "url", "link", "self"} {
		if link == "" {
			link = valueString(obj[key])
		}
	}
	return ref, link
}

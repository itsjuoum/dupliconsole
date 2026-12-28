package console

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMultipleCustomWebhooksHeadersBodyTemplatesAndEditing(t *testing.T) {
	var mu sync.Mutex
	var firstBody map[string]any
	var firstHeaders http.Header
	var firstCalls int
	var secondCalls int
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var obj map[string]any
		_ = json.Unmarshal(b, &obj)
		mu.Lock()
		firstCalls++
		firstBody = obj
		firstHeaders = r.Header.Clone()
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		secondCalls++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	bodyTemplate := `{"title":"{{title}}","machine":"{{machine}}","backup":"{{backup}}","event_key":"{{event_key}}","severity":"{{severity}}","alert":{{alert_id}},"console":"{{console_url}}","org":"{{organization}}","raw":{{json}}}`
	resp, page := a.postForm("/settings/webhooks", map[string][]string{
		"webhook_name": {"Ops API"}, "webhook_preset": {"generic"}, "webhook_enabled": {"1"},
		"webhook_url": {first.URL}, "webhook_headers": {"Authorization: Bearer token-123\nX-API-Key: key-456"},
		"webhook_body_template": {bodyTemplate}, "webhook_events_present": {"1"},
		"webhook_events": {"backupreport.received.failed"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook saved") {
		t.Fatalf("create custom webhook: %d %.200s", resp.StatusCode, page)
	}
	resp, page = a.postForm("/settings/webhooks", map[string][]string{
		"webhook_name": {"Case-only Slack"}, "webhook_preset": {"slack"}, "webhook_enabled": {"1"},
		"webhook_url": {second.URL}, "webhook_events_present": {"1"}, "webhook_events": {"alert.opened"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook saved") {
		t.Fatalf("create second webhook: %d %.200s", resp.StatusCode, page)
	}
	webhooks, err := a.store.ListWebhooks(ctx)
	if err != nil || len(webhooks) != 2 {
		t.Fatalf("webhooks = %+v err=%v", webhooks, err)
	}
	opsID := webhooks[0].ID
	if webhooks[0].Headers["Authorization"] != "Bearer token-123" || webhooks[0].Headers["X-Api-Key"] != "key-456" {
		t.Fatalf("custom headers = %+v", webhooks[0].Headers)
	}

	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0.Add(-time.Hour), "custom-webhook-machine", "Vault NAS")
	if _, _, err := a.store.RaiseAlert(ctx, Alert{
		Fingerprint: "custom-webhook:failed", Kind: "backup_failed", Severity: "error",
		MachineID: m.ID, BackupID: "DB-1", BackupName: "Vault", Title: "Backup failed: Vault", Detail: "boom",
	}, t0); err != nil {
		t.Fatal(err)
	}
	a.app.syncAlertNotifications(ctx, t0)
	a.app.processDeliveries(ctx, t0)
	mu.Lock()
	if firstCalls != 1 || secondCalls != 0 {
		mu.Unlock()
		t.Fatalf("webhook calls first=%d second=%d", firstCalls, secondCalls)
	}
	if firstHeaders.Get("Authorization") != "Bearer token-123" || firstHeaders.Get("X-Api-Key") != "key-456" {
		mu.Unlock()
		t.Fatalf("delivered auth headers = %+v", firstHeaders)
	}
	if firstHeaders.Get("X-Duplicati-Event") != "alert" || firstHeaders.Get("X-DupliConsole-Webhook") != itoa(opsID) {
		mu.Unlock()
		t.Fatalf("delivered webhook headers = %+v", firstHeaders)
	}
	if firstBody["title"] != "Backup failed: Vault" || firstBody["machine"] != "Vault NAS" || firstBody["backup"] != "Vault" ||
		firstBody["event_key"] != "backupreport.received.failed" || firstBody["severity"] != "error" ||
		firstBody["alert"] != float64(1) || firstBody["org"] != "DupliConsole" ||
		!strings.HasSuffix(firstBody["console"].(string), "/alerts") {
		mu.Unlock()
		t.Fatalf("custom rendered body = %#v", firstBody)
	}
	raw, _ := firstBody["raw"].(map[string]any)
	if raw["schemaVersion"] != float64(1) || raw["eventKey"] != "backupreport.received.failed" {
		mu.Unlock()
		t.Fatalf("raw structured placeholder = %#v", firstBody["raw"])
	}
	mu.Unlock()

	// Editing the JSON body keeps the saved URL and headers when those fields are blank.
	resp, page = a.postForm("/settings/webhooks/"+itoa(opsID), map[string][]string{
		"webhook_name": {"Ops API edited"}, "webhook_preset": {"generic"}, "webhook_enabled": {"1"},
		"webhook_body_template":  {`{"text":"{{title}} ({{severity}}) on {{machine}}"}`},
		"webhook_events_present": {"1"}, "webhook_events": {"backupreport.received.failed"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook saved") {
		t.Fatalf("update custom webhook: %d %.200s", resp.StatusCode, page)
	}
	edited, err := a.store.GetWebhook(ctx, opsID)
	if err != nil {
		t.Fatal(err)
	}
	if edited.Name != "Ops API edited" || edited.URL != first.URL || edited.Headers["Authorization"] != "Bearer token-123" || edited.BodyTemplate != `{"text":"{{title}} ({{severity}}) on {{machine}}"}` {
		t.Fatalf("edited webhook = %+v", edited)
	}
	if _, _, err := a.store.RaiseAlert(ctx, Alert{
		Fingerprint: "custom-webhook:edited", Kind: "backup_failed", Severity: "error",
		MachineID: m.ID, BackupID: "DB-1", BackupName: "Vault", Title: "Backup failed again", Detail: "boom",
	}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	a.app.syncAlertNotifications(ctx, t0.Add(time.Minute))
	a.app.processDeliveries(ctx, t0.Add(time.Minute))
	mu.Lock()
	if firstCalls != 2 || firstBody["text"] != "Backup failed again (error) on Vault NAS" {
		mu.Unlock()
		t.Fatalf("edited body = %#v calls=%d", firstBody, firstCalls)
	}
	mu.Unlock()

	// Test button sends the saved body/headers and reports success.
	resp, page = a.postForm("/settings/webhooks/"+itoa(opsID)+"/test", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Test notification sent") {
		t.Fatalf("test webhook: %d %.200s", resp.StatusCode, page)
	}
	// Invalid JSON body templates are rejected.
	resp, page = a.postForm("/settings/webhooks", map[string][]string{
		"webhook_name": {"Broken"}, "webhook_preset": {"generic"}, "webhook_enabled": {"1"},
		"webhook_url": {first.URL}, "webhook_body_template": {`{"broken": }`},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Check the webhook name, URL, headers") {
		t.Fatalf("invalid template response: %d %.200s", resp.StatusCode, page)
	}
	if list, _ := a.store.ListWebhooks(ctx); len(list) != 2 {
		t.Fatalf("invalid template created a webhook: %+v", list)
	}
	// Delete removes the webhook.
	secondID := webhooks[1].ID
	resp, page = a.postForm("/settings/webhooks/"+itoa(secondID)+"/delete", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook deleted") {
		t.Fatalf("delete webhook: %d %.200s", resp.StatusCode, page)
	}
	if list, _ := a.store.ListWebhooks(ctx); len(list) != 1 || list[0].ID != opsID {
		t.Fatalf("after delete webhooks = %+v", list)
	}
}

func TestLegacyNotificationSettingsMigrateToWebhooks(t *testing.T) {
	ctx := context.Background()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SetSetting(ctx, "notify.webhook.enabled", "1"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.webhook.url", "https://generic.example.test/hook"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.webhook.events", "alert.opened"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.webhook.filter.machines", "Legacy Box"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.webhook.format", "legacy"); err != nil {
		t.Fatal(err)
	}
	slackSecret, err := encryptWithStore(ctx, store, "https://hooks.slack.com/services/T/B/legacy-token")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.slack.enabled", "1"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.slack.webhook_url", slackSecret); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.slack.events", "none"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.slack.title_template", "Alert: {{title}}"); err != nil {
		t.Fatal(err)
	}
	discordSecret, err := encryptWithStore(ctx, store, "https://discord.com/api/webhooks/1/legacy-token")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.discord.enabled", "0"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "notify.discord.webhook_url", discordSecret); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Addr: "127.0.0.1:0"}
	app, err := NewServer(ctx, cfg, store, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	webhooks, err := store.ListWebhooks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(webhooks) != 3 {
		t.Fatalf("migrated webhooks = %+v", webhooks)
	}
	if webhooks[0].Name != "Webhook" || webhooks[0].Preset != "generic" || webhooks[0].URL != "https://generic.example.test/hook" ||
		!webhooks[0].Enabled || webhooks[0].Events != "alert.opened" || webhooks[0].FilterMachines != "Legacy Box" {
		t.Fatalf("migrated generic webhook = %+v", webhooks[0])
	}
	if webhooks[0].BodyTemplate != `{"event":"{{event}}","severity":"{{severity}}","title":"{{title}}","detail":"{{detail}}","machine":"{{machine}}","backup":"{{backup}}","alertId":{{alert_id}},"timestamp":"{{timestamp}}"}` {
		t.Fatalf("migrated legacy payload template = %q", webhooks[0].BodyTemplate)
	}
	if webhooks[1].Name != "Slack" || webhooks[1].Preset != "slack" || !strings.Contains(webhooks[1].URL, "legacy-token") || webhooks[1].Events != "none" ||
		webhooks[1].BodyTemplate != `{"text":"Alert: {{title}}\n{{detail}}"}` {
		t.Fatalf("migrated Slack webhook = %+v", webhooks[1])
	}
	if webhooks[2].Name != "Discord" || webhooks[2].Preset != "discord" || webhooks[2].Enabled || !strings.Contains(webhooks[2].URL, "legacy-token") {
		t.Fatalf("migrated Discord webhook = %+v", webhooks[2])
	}
	var storedURL string
	if err := store.db.QueryRow(`SELECT url FROM webhooks WHERE id = ?`, webhooks[1].ID).Scan(&storedURL); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedURL, encryptedPrefix) || strings.Contains(storedURL, "legacy-token") {
		t.Fatalf("migrated Slack URL stored without encryption: %q", storedURL)
	}
	app.Close()
	// Restarting does not duplicate the migrated rows.
	app2, err := NewServer(ctx, cfg, store, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer app2.Close()
	again, err := store.ListWebhooks(ctx)
	if err != nil || len(again) != 3 {
		t.Fatalf("migration not idempotent: %+v err=%v", again, err)
	}
}

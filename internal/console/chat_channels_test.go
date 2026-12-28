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

func TestSlackAndDiscordWebhookPresetsAndEncryptedSecrets(t *testing.T) {
	var mu sync.Mutex
	var slackBody, discordBody map[string]any
	var slackAuth, discordAuth string
	slack := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(b, &slackBody)
		slackAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer slack.Close()
	discord := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(b, &discordBody)
		discordAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer discord.Close()

	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	resp, page := a.postForm("/settings/webhooks", map[string][]string{
		"webhook_name": {"Slack alerts"}, "webhook_preset": {"slack"}, "webhook_enabled": {"1"},
		"webhook_url":     {slack.URL + "/services/T/B/secret-token"},
		"webhook_headers": {"Authorization: Bearer slack-secret"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook saved") {
		t.Fatalf("save Slack webhook: %d %.200s", resp.StatusCode, page)
	}
	resp, page = a.postForm("/settings/webhooks", map[string][]string{
		"webhook_name": {"Discord alerts"}, "webhook_preset": {"discord"}, "webhook_enabled": {"1"},
		"webhook_url":     {discord.URL + "/api/webhooks/1/secret-token"},
		"webhook_headers": {"Authorization: Bearer discord-secret"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook saved") {
		t.Fatalf("save Discord webhook: %d %.200s", resp.StatusCode, page)
	}
	webhooks, err := a.store.ListWebhooks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(webhooks) != 2 || webhooks[0].Preset != "slack" || webhooks[1].Preset != "discord" {
		t.Fatalf("saved webhooks = %+v", webhooks)
	}
	// Webhook URLs and custom headers are encrypted at rest and not rendered back.
	pageText := string(page)
	for _, secret := range []string{"secret-token", "slack-secret", "discord-secret"} {
		if strings.Contains(pageText, secret) {
			t.Fatalf("webhook secret %q leaked into settings HTML", secret)
		}
	}
	for _, wh := range webhooks {
		var storedURL, storedHeaders string
		if err := a.store.db.QueryRow(`SELECT url, headers FROM webhooks WHERE id = ?`, wh.ID).Scan(&storedURL, &storedHeaders); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(storedURL, encryptedPrefix) || strings.Contains(storedURL, "secret-token") {
			t.Fatalf("webhook URL stored without encryption: %q", storedURL)
		}
		if !strings.HasPrefix(storedHeaders, encryptedPrefix) || strings.Contains(storedHeaders, "secret") {
			t.Fatalf("webhook headers stored without encryption: %q", storedHeaders)
		}
	}
	// Saving with blank URL and header fields keeps the stored values.
	slackID := webhooks[0].ID
	resp, page = a.postForm("/settings/webhooks/"+itoa(slackID), map[string][]string{
		"webhook_name": {"Slack alerts"}, "webhook_preset": {"slack"}, "webhook_enabled": {"1"},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save keep URL/headers: %d", resp.StatusCode)
	}
	updated, err := a.store.GetWebhook(ctx, slackID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(updated.URL, "secret-token") || updated.Headers["Authorization"] != "Bearer slack-secret" {
		t.Fatalf("blank save dropped URL or headers: %+v", updated)
	}

	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "chat:1", Kind: "backup_failed", Severity: "error", Title: "Backup failed: Docs", Detail: "boom"}, now); err != nil {
		t.Fatal(err)
	}
	a.app.syncAlertNotifications(ctx, now)
	a.app.processDeliveries(ctx, now)
	mu.Lock()
	defer mu.Unlock()
	if slackBody == nil || !strings.Contains(slackBody["text"].(string), "Backup failed: Docs") || slackAuth != "Bearer slack-secret" {
		t.Fatalf("Slack payload = %#v auth=%q", slackBody, slackAuth)
	}
	if discordBody == nil || !strings.Contains(discordBody["content"].(string), "Backup failed: Docs") || discordAuth != "Bearer discord-secret" {
		t.Fatalf("Discord payload = %#v auth=%q", discordBody, discordAuth)
	}
	// Delivery targets do not store the secret webhook URLs.
	deliveries, _ := a.store.ListDeliveries(ctx, 10)
	for _, d := range deliveries {
		if strings.Contains(d.Target, "secret-token") {
			t.Fatalf("delivery target leaked secret: %+v", d)
		}
	}
}

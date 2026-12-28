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

func TestAlertNotificationTemplates(t *testing.T) {
	var mu sync.Mutex
	var payload map[string]any
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(b, &payload)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	resp, page := a.postForm("/settings/notifications", map[string][]string{
		"default_level":  {"error"},
		"template_title": {"{{severity}} :: {{backup}} :: {{title}}"},
		"template_body":  {"M={{machine}} D={{detail}} {{date}}"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Notification settings saved") {
		t.Fatalf("save templates: %d %.200s", resp.StatusCode, page)
	}
	if _, err := a.store.CreateWebhook(ctx, Webhook{Name: "Template webhook", Preset: "generic", URL: receiver.URL, Enabled: true, Headers: map[string]string{}}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	n := a.app.notificationSettings(ctx)
	if n.TitleTemplate == "" || n.BodyTemplate == "" {
		t.Fatalf("templates not saved: %+v", n)
	}
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	msg := notificationPayload{
		Event: "alert", Severity: "error", Title: "Backup failed: Docs", Detail: "boom",
		Machine: "Box", Backup: "Docs", AlertID: 7, Timestamp: now,
	}
	rendered := applyNotificationTemplates(n, "webhook", msg)
	if rendered.Title != "error :: Docs :: Backup failed: Docs" || rendered.Detail != "M=Box D=boom 2026-12-28" {
		t.Fatalf("rendered template = %+v", rendered)
	}
	// A per-channel override beats the global template for that channel only.
	n.ChannelBodies = map[string]string{"ntfy": "OVERRIDE {{title}}"}
	if got := applyNotificationTemplates(n, "ntfy", msg); got.Detail != "OVERRIDE Backup failed: Docs" {
		t.Fatalf("channel override detail = %q", got.Detail)
	}
	if got := applyNotificationTemplates(n, "email", msg); got.Detail != "M=Box D=boom 2026-12-28" {
		t.Fatalf("other channel should use global template: %q", got.Detail)
	}
	if _, _, err := a.store.RaiseAlert(ctx, Alert{
		Fingerprint: "template:alert", Kind: "backup_failed", Severity: "error",
		MachineID: "m-x", BackupID: "DB-1", BackupName: "Docs", Title: "Backup failed: Docs", Detail: "boom",
	}, now); err != nil {
		t.Fatal(err)
	}
	a.app.syncAlertNotifications(ctx, now)
	a.app.processDeliveries(ctx, now)
	mu.Lock()
	defer mu.Unlock()
	if payload == nil {
		t.Fatal("webhook not delivered")
	}
	if payload["summary"] != "error :: Docs :: Backup failed: Docs" {
		t.Fatalf("rendered webhook summary = %#v", payload["summary"])
	}
	data, _ := payload["data"].(map[string]any)
	if data["detail"] != "M= D=boom 2026-12-28" {
		t.Fatalf("rendered webhook detail = %#v", data["detail"])
	}
}

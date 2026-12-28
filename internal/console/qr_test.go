package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestNtfyQRSetup(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	if err := a.app.saveNotificationSettings(ctx, NotificationSettings{
		DefaultLevel: NotifyError, NtfyEnabled: true, NtfyServer: "https://ntfy.example", NtfyTopic: "dupli alerts",
	}); err != nil {
		t.Fatal(err)
	}
	resp, page := a.get("/settings")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Subscribe on phone") || !strings.Contains(string(page), "https://ntfy.example/dupli%20alerts") || !strings.Contains(string(page), "/settings/ntfy-qr.png") {
		t.Fatalf("ntfy QR missing: %d", resp.StatusCode)
	}
	resp, png := a.get("/settings/ntfy-qr.png")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" || len(png) < 8 || string(png[:4]) != "\x89PNG" {
		t.Fatalf("ntfy QR image = %d type=%s len=%d", resp.StatusCode, resp.Header.Get("Content-Type"), len(png))
	}
	// Clearing the topic removes the QR block.
	if err := a.store.SetSetting(ctx, "notify.ntfy.topic", ""); err != nil {
		t.Fatal(err)
	}
	resp, page = a.get("/settings")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Subscribe on phone") {
		t.Fatalf("ntfy QR shown without topic: %d", resp.StatusCode)
	}
}

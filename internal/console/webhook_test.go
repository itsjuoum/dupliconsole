package console

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebhookSecretRotationAndTimestampedSignature(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()

	resp, page := a.postForm("/settings/notifications/rotate-secret", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook signing secret ready") {
		t.Fatalf("rotate webhook secret: %d %.300s", resp.StatusCode, page)
	}
	m := regexp.MustCompile(`id="new-webhook-secret"[^>]*value="([^"]+)"`).FindSubmatch(page)
	if m == nil {
		t.Fatal("rotated webhook secret not shown once")
	}
	secret := string(m[1])
	if !strings.HasPrefix(secret, "whsec_") {
		t.Fatalf("secret prefix = %q", secret)
	}
	resp, page = a.get("/settings")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), secret) {
		t.Fatal("webhook secret shown again after reload")
	}
	stored, _, _ := a.store.GetSetting(ctx, "notify.webhook.secret")
	if !strings.HasPrefix(stored, encryptedPrefix) || strings.Contains(stored, secret) {
		t.Fatalf("webhook secret not encrypted at rest: %q", stored)
	}
	plain, err := a.app.decryptSetting(ctx, stored)
	if err != nil || plain != secret {
		t.Fatalf("stored webhook secret mismatch: %q %v", plain, err)
	}

	var mu sync.Mutex
	var headers http.Header
	var body []byte
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		headers = r.Header.Clone()
		body = b
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	if _, err := a.store.CreateWebhook(ctx, Webhook{
		Name: "Signed webhook", Preset: "generic", URL: receiver.URL, Enabled: true, Headers: map[string]string{},
	}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "webhook:signed", Kind: "backup_failed", Severity: "error", Title: "Backup failed: Docs"}, now); err != nil {
		t.Fatal(err)
	}
	a.app.syncAlertNotifications(ctx, now)
	a.app.processDeliveries(ctx, now)
	mu.Lock()
	defer mu.Unlock()
	if headers == nil {
		t.Fatal("webhook not delivered")
	}
	sig := headers.Get("X-Duplicati-Signature")
	parts := map[string]string{}
	for _, part := range strings.Split(sig, ",") {
		k, v, ok := strings.Cut(part, "=")
		if ok {
			parts[k] = v
		}
	}
	if parts["t"] == "" || parts["v1"] == "" {
		t.Fatalf("missing timestamp signature header: %q", sig)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts["t"] + "."))
	mac.Write(body)
	if want := hex.EncodeToString(mac.Sum(nil)); parts["v1"] != want {
		t.Fatalf("timestamp signature = %q, want %q", parts["v1"], want)
	}
	if headers.Get("X-Duplicati-Event") != "alert" || !strings.HasPrefix(headers.Get("X-Duplicati-Delivery"), "del_") {
		t.Fatalf("official webhook headers = %+v", headers)
	}
	if !strings.HasPrefix(headers.Get("X-DupliConsole-Signature"), "sha256=") {
		t.Fatal("legacy signature header missing")
	}
	var structured map[string]any
	if err := json.Unmarshal(body, &structured); err != nil {
		t.Fatal(err)
	}
	if structured["schemaVersion"].(float64) != 1 || structured["eventKey"] != "backupreport.received.failed" || structured["severity"] != "Critical" || structured["organization"] == nil {
		t.Fatalf("structured webhook payload = %#v", structured)
	}
}

func TestNotificationChannelPausesAfterTenFailuresAndResumes(t *testing.T) {
	var mu sync.Mutex
	status := http.StatusInternalServerError
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st := status
		mu.Unlock()
		w.WriteHeader(st)
	}))
	defer receiver.Close()
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	wh, err := a.store.CreateWebhook(ctx, Webhook{
		Name: "Flaky webhook", Preset: "generic", URL: receiver.URL, Enabled: true, Headers: map[string]string{},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	channel := webhookChannelName(wh.ID)
	for i := 0; i < 10; i++ {
		if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "pause:" + string(rune('a'+i)), Kind: "backup_failed", Severity: "error", Title: "Backup failed"}, now); err != nil {
			t.Fatal(err)
		}
	}
	a.app.syncAlertNotifications(ctx, now)
	a.app.processDeliveries(ctx, now)                     // attempt 1 -> pending
	a.app.processDeliveries(ctx, now.Add(10*time.Minute)) // attempt 2 -> pending
	a.app.processDeliveries(ctx, now.Add(30*time.Minute)) // attempt 3 -> failed
	if !a.app.channelPaused(ctx, channel) {
		failed, _ := a.store.ConsecutiveFailedDeliveries(ctx, channel, 20)
		t.Fatalf("webhook not paused after failures: failed=%d", failed)
	}
	deliveries, _ := a.store.ListDeliveries(ctx, 100)
	before := len(deliveries)
	if before < 10 {
		t.Fatalf("expected 10 failed deliveries, got %d", before)
	}
	// While paused no new deliveries are queued.
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "pause:new", Kind: "backup_failed", Severity: "error", Title: "Backup failed"}, now.Add(31*time.Minute)); err != nil {
		t.Fatal(err)
	}
	a.app.syncAlertNotifications(ctx, now.Add(31*time.Minute))
	deliveries, _ = a.store.ListDeliveries(ctx, 100)
	if len(deliveries) != before {
		t.Fatalf("paused channel queued new delivery: %d -> %d", before, len(deliveries))
	}
	// Admin resume clears the pause and queues new alerts again.
	resp, page := a.postForm("/settings/webhooks/"+itoa(wh.ID)+"/resume", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Notification channel resumed") {
		t.Fatalf("resume channel: %d %.200s", resp.StatusCode, page)
	}
	if a.app.channelPaused(ctx, channel) {
		t.Fatal("channel still paused after resume")
	}
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "pause:after", Kind: "backup_failed", Severity: "error", Title: "Backup failed"}, now.Add(32*time.Minute)); err != nil {
		t.Fatal(err)
	}
	a.app.syncAlertNotifications(ctx, now.Add(32*time.Minute))
	deliveries, _ = a.store.ListDeliveries(ctx, 100)
	if len(deliveries) != before+1 {
		t.Fatalf("resumed channel did not queue delivery: %d -> %d", before, len(deliveries))
	}
}

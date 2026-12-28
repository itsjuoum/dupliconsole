package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDailySummarySettingsTemplateAndGuards(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, now.Add(-2*time.Hour), "summary-machine", "Summary Box")
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", now.Add(-time.Hour))

	resp, page := a.get("/settings")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Daily summary email") {
		t.Fatalf("settings missing daily summary: %d", resp.StatusCode)
	}
	// Enabling without SMTP env transport is refused.
	resp, page = a.postForm("/settings/summary", map[string][]string{
		"summary_enabled": {"1"}, "summary_hour": {"8"}, "summary_recipients": {"ops@example.com"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "SMTP transport is not configured") {
		t.Fatalf("enable summary without SMTP: %d %.200s", resp.StatusCode, page)
	}

	a.app.cfg.SMTP = SMTPConfig{Host: "smtp.example.test", Port: 587, From: "backup@example.test", TLS: true}
	subjectT := "Daily {{date}} failed={{failed24}}"
	bodyT := "{{online}}/{{machines}} jobs={{jobs}} problems:\n{{openProblems}}"
	resp, page = a.postForm("/settings/summary", map[string][]string{
		"summary_enabled": {"1"}, "summary_hour": {"23"}, "summary_recipients": {"ops@example.com, owner@example.com"},
		"summary_subject": {subjectT}, "summary_body": {bodyT},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Daily summary settings saved") {
		t.Fatalf("save summary settings: %d %.200s", resp.StatusCode, page)
	}
	settings := a.app.summarySettings(ctx)
	if !settings.Enabled || settings.Hour != 23 || settings.Recipients != "ops@example.com, owner@example.com" || settings.Subject != subjectT || settings.Body != bodyT {
		t.Fatalf("summary settings = %+v", settings)
	}
	subject, body, recipients, err := a.app.buildDailySummaryMessage(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subject, "Daily 2026-12-28") || !strings.Contains(subject, "failed=1") {
		t.Fatalf("rendered summary subject = %q", subject)
	}
	if !strings.Contains(body, "0/1") || !strings.Contains(body, "jobs=1") || !strings.Contains(body, "Backup failed: Docs") {
		t.Fatalf("rendered summary body = %q", body)
	}
	if recipients != "ops@example.com, owner@example.com" {
		t.Fatalf("recipients = %q", recipients)
	}

	// Scheduling skips before the configured hour and does not record an attempt.
	if err := a.app.sendDailySummary(ctx, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC), false); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := a.store.GetSetting(ctx, "summary.last_attempt_date"); got != "" {
		t.Fatalf("summary attempted before hour: %q", got)
	}
	// Manual send fails cleanly when SMTP is not configured at all.
	a.app.cfg.SMTP = SMTPConfig{}
	resp, page = a.postForm("/settings/summary/send", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Could not send the daily summary") {
		t.Fatalf("manual summary without SMTP: %d %.200s", resp.StatusCode, page)
	}
	// Invalid hour is rejected.
	resp, page = a.postForm("/settings/summary", map[string][]string{
		"summary_hour": {"99"}, "summary_recipients": {"ops@example.com"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Check the daily summary hour") {
		t.Fatalf("invalid summary hour: %d %.200s", resp.StatusCode, page)
	}
}

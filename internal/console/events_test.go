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

func TestChannelEventSubscriptionsAndCaseAlertEvents(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var obj map[string]any
		_ = json.Unmarshal(b, &obj)
		mu.Lock()
		bodies = append(bodies, obj)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "event-machine", "Event Box")
	resp, page := a.postForm("/settings/webhooks", map[string][]string{
		"webhook_name": {"Case events"}, "webhook_preset": {"generic"}, "webhook_enabled": {"1"},
		"webhook_url": {receiver.URL}, "webhook_events_present": {"1"},
		"webhook_events": {"alert.opened", "alert.repeated", "alert.resolved"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook saved") {
		t.Fatalf("save event subscriptions: %d %.200s", resp.StatusCode, page)
	}
	webhooks, err := a.store.ListWebhooks(ctx)
	if err != nil || len(webhooks) != 1 {
		t.Fatalf("webhooks = %+v err=%v", webhooks, err)
	}
	wh := webhooks[0]
	if !webhookHasEvent(wh, "alert.opened") || webhookHasEvent(wh, "backupreport.received.failed") {
		t.Fatalf("webhook subscriptions = %q", wh.Events)
	}
	n := a.app.notificationSettings(ctx)
	if !n.ChannelHasEvent("ntfy", "backupreport.received.failed") {
		t.Fatal("unset channel should default to all events")
	}

	srv := &Server{store: a.store, log: testLogger(), hub: a.app.hub, cfg: a.app.cfg}
	// A report event the webhook is not subscribed to is not queued.
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "event-filter:success", Kind: "backup_success", Severity: "info", MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", Title: "Backup succeeded: Docs"}, t0); err != nil {
		t.Fatal(err)
	}
	srv.syncAlertNotifications(ctx, t0)
	if d, _ := a.store.ListDeliveries(ctx, 10); len(d) != 0 {
		t.Fatalf("unsubscribed report event queued: %+v", d)
	}
	// A subscribed alert case event opens and is delivered with official fields.
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "event-case:open", Kind: "backup_failed", Severity: "error", MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", RunID: "run-event-1", Title: "Backup failed: Docs", Detail: "boom"}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	srv.syncCaseEventNotifications(ctx, t0.Add(2*time.Minute))
	srv.processDeliveries(ctx, t0.Add(2*time.Minute))
	mu.Lock()
	if len(bodies) != 1 {
		mu.Unlock()
		t.Fatalf("case opened deliveries = %d", len(bodies))
	}
	opened := bodies[0]
	mu.Unlock()
	if opened["eventKey"] != "alert.opened" || opened["schemaVersion"].(float64) != 1 || opened["severity"] != "Warning" {
		t.Fatalf("opened payload = %#v", opened)
	}
	data, _ := opened["data"].(map[string]any)
	if data["alertCaseId"] == nil || data["incident"].(float64) != 1 || data["kind"] != "BackupFailed" {
		t.Fatalf("opened data = %#v", data)
	}
	if data["sourceEventKey"] != "backupreport.received.failed" || data["sourceId"] != "run-event-1" || data["openedAt"] != t0.Add(time.Minute).Format(time.RFC3339) {
		t.Fatalf("opened case fields = %#v", data)
	}
	if _, has := data["resolvedBy"]; has {
		t.Fatalf("opened payload should not carry resolvedBy: %#v", data)
	}
	if !strings.Contains(opened["summary"].(string), "Backup failed: Docs") {
		t.Fatalf("opened summary = %#v", opened["summary"])
	}
	deliveries, _ := a.store.ListDeliveries(ctx, 10)
	if len(deliveries) != 1 || deliveries[0].SourceEventKey != "backupreport.received.failed" || deliveries[0].SourceID != "run-event-1" ||
		deliveries[0].ResolvedBy != "" || deliveries[0].OpenedAt == nil || !deliveries[0].OpenedAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("opened delivery row = %+v", deliveries)
	}

	// A second failed report repeats the case and sends alert.repeated.
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "event-case:repeat", Kind: "backup_failed", Severity: "error", MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", RunID: "run-event-2", Title: "Backup failed: Docs", Detail: "again"}, t0.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	srv.syncCaseEventNotifications(ctx, t0.Add(4*time.Minute))
	srv.processDeliveries(ctx, t0.Add(4*time.Minute))
	mu.Lock()
	if len(bodies) != 2 || bodies[1]["eventKey"] != "alert.repeated" {
		mu.Unlock()
		t.Fatalf("repeat deliveries = %#v", bodies)
	}
	repeatData, _ := bodies[1]["data"].(map[string]any)
	if repeatData["kind"] != "BackupFailed" || repeatData["sourceEventKey"] != "backupreport.received.failed" ||
		repeatData["sourceId"] != "run-event-2" || repeatData["openedAt"] == nil {
		mu.Unlock()
		t.Fatalf("repeat case fields = %#v", repeatData)
	}
	mu.Unlock()

	// Resolving the case sends alert.resolved with Info severity.
	cases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	if len(cases) != 1 {
		t.Fatalf("open cases = %+v", cases)
	}
	if err := a.store.ResolveCaseByID(ctx, cases[0].ID, "Closed by hand", "manual", "test resolve", t0.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	srv.syncCaseEventNotifications(ctx, t0.Add(6*time.Minute))
	srv.processDeliveries(ctx, t0.Add(6*time.Minute))
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 3 {
		t.Fatalf("resolved deliveries = %d", len(bodies))
	}
	if bodies[2]["eventKey"] != "alert.resolved" || bodies[2]["severity"] != "Info" {
		t.Fatalf("resolved payload = %#v", bodies[2])
	}
	resolvedData, _ := bodies[2]["data"].(map[string]any)
	if resolvedData["kind"] != "BackupFailed" || resolvedData["resolvedBy"] != "Manual" ||
		resolvedData["openedAt"] != t0.Add(time.Minute).Format(time.RFC3339) || resolvedData["sourceEventKey"] != nil || resolvedData["sourceId"] != nil {
		t.Fatalf("resolved case fields = %#v", resolvedData)
	}
	deliveries, _ = a.store.ListDeliveries(ctx, 10)
	if len(deliveries) != 3 || deliveries[0].Event != "alert.resolved" || deliveries[0].ResolvedBy != "Manual" ||
		deliveries[0].OpenedAt == nil || deliveries[0].SourceEventKey != "" || deliveries[0].SourceID != "" {
		t.Fatalf("resolved delivery row = %+v", deliveries)
	}
	// Syncing again does not replay already handled case events.
	srv.syncCaseEventNotifications(ctx, t0.Add(7*time.Minute))
	events, _ := a.store.ListUnnotifiedCaseEvents(ctx, 20)
	if len(events) != 0 {
		t.Fatalf("case events replayed: %+v", events)
	}
}

func TestCaseEventSourceKeyMapping(t *testing.T) {
	cases := []struct {
		problem, eventKind, source, reason, want string
	}{
		{"backup_failed", caseOpened, "backup report", "", "backupreport.received.failed"},
		{"backup_warning", caseRepeated, "backup report", "", "backupreport.received.warning"},
		{"backup_abnormality", caseOpened, "analysis", "", "backupreport.abnormality.detected"},
		{"restore_test_failed", caseOpened, "restore test report", "", "restoretest.received.failed"},
		{"restore_test_overdue", caseOpened, "restore test policy", "", "restoretest.overdue"},
		{"backup_failed", caseResolvedKind, "backup report", "A successful backup", "backupreport.received.success"},
		{"backup_failed", caseResolvedKind, "backup report", "A later report", "backupreport.received.warning"},
		{"backup_warning", caseResolvedKind, "backup report", "A later report", "backupreport.received.failed"},
		{"restore_test_failed", caseResolvedKind, "restore test report", "A passing restore test", "restoretest.received.success"},
		{"backup_failed", caseResolvedKind, "manual", "Closed by hand", ""},
		{"backup_failed", caseResolvedKind, "expiry", "Expired", ""},
	}
	for _, tc := range cases {
		if got := caseEventSourceKey(tc.problem, tc.eventKind, tc.source, tc.reason); got != tc.want {
			t.Errorf("caseEventSourceKey(%q, %q, %q, %q) = %q, want %q", tc.problem, tc.eventKind, tc.source, tc.reason, got, tc.want)
		}
	}
}

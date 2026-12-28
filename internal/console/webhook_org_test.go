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

func TestStructuredWebhookOrganizationFields(t *testing.T) {
	var mu sync.Mutex
	var body map[string]any
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var obj map[string]any
		_ = json.Unmarshal(b, &obj)
		mu.Lock()
		body = obj
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	createOrgViaUI(t, a, "Customer A", DefaultOrganizationID)
	customer := orgByParentAndName(t, a, DefaultOrganizationID, "Customer A")
	m := seedMachine(t, a.store, t0, "webhook-org-machine", "Branch NAS")
	if err := a.store.SetMachineOrganization(ctx, m.ID, customer.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.CreateWebhook(ctx, Webhook{Name: "Organization webhook", Preset: "generic", URL: receiver.URL, Enabled: true, Headers: map[string]string{}}, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.store.RaiseAlert(ctx, Alert{
		Fingerprint: "webhook-org:failed", Kind: "backup_failed", Severity: "error",
		MachineID: m.ID, BackupID: "DB-1", BackupName: "Branch Docs", RunID: "run-org-1",
		Title: "Backup failed: Branch Docs", Detail: "boom",
	}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	srv := &Server{store: a.store, log: testLogger(), hub: a.app.hub, cfg: a.app.cfg}
	srv.syncAlertNotifications(ctx, t0.Add(2*time.Minute))
	srv.processDeliveries(ctx, t0.Add(2*time.Minute))
	mu.Lock()
	defer mu.Unlock()
	if body == nil {
		t.Fatal("webhook not delivered")
	}
	if body["eventKey"] != "backupreport.received.failed" {
		t.Fatalf("webhook event = %#v", body["eventKey"])
	}
	org, _ := body["organization"].(map[string]any)
	if org["id"] != customer.ID || org["name"] != "Customer A" || org["rootOrganizationId"] != DefaultOrganizationID {
		t.Fatalf("webhook organization = %#v", body["organization"])
	}
	if data, _ := body["data"].(map[string]any); data["organizationId"] != customer.ID {
		t.Fatalf("webhook data organizationId = %#v", body["data"])
	}
}

func TestAcknowledgedCaseSuppressesRepeatedAlerts(t *testing.T) {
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
	m := seedMachine(t, a.store, t0, "ack-suppress-machine", "Quiet NAS")
	if _, err := a.store.CreateWebhook(ctx, Webhook{
		Name: "Case webhook", Preset: "generic", URL: receiver.URL, Enabled: true, Headers: map[string]string{},
		Events: "alert.opened,alert.repeated,alert.resolved",
	}, t0); err != nil {
		t.Fatal(err)
	}
	srv := &Server{store: a.store, log: testLogger(), hub: a.app.hub, cfg: a.app.cfg}
	raiseFailed := func(fp, runID string, at time.Time) {
		t.Helper()
		if _, _, err := a.store.RaiseAlert(ctx, Alert{
			Fingerprint: fp, Kind: "backup_failed", Severity: "error", MachineID: m.ID,
			BackupID: "DB-1", BackupName: "Docs", RunID: runID,
			Title: "Backup failed: Docs", Detail: "boom",
		}, at); err != nil {
			t.Fatal(err)
		}
	}
	raiseFailed("ack-suppress:open", "run-1", t0.Add(time.Minute))
	srv.syncCaseEventNotifications(ctx, t0.Add(2*time.Minute))
	srv.processDeliveries(ctx, t0.Add(2*time.Minute))
	mu.Lock()
	if len(bodies) != 1 || bodies[0]["eventKey"] != "alert.opened" {
		mu.Unlock()
		t.Fatalf("opened deliveries = %#v", bodies)
	}
	mu.Unlock()
	cases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	if len(cases) != 1 {
		t.Fatalf("open cases = %+v", cases)
	}
	caseID := cases[0].ID
	if err := a.store.AcknowledgeCase(ctx, caseID, "administrator", "INC-42", t0.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// Repeats keep counting on the case, but no alert.repeated is delivered or exposed to the API.
	raiseFailed("ack-suppress:repeat", "run-2", t0.Add(4*time.Minute))
	srv.syncCaseEventNotifications(ctx, t0.Add(5*time.Minute))
	srv.processDeliveries(ctx, t0.Add(5*time.Minute))
	mu.Lock()
	if len(bodies) != 1 {
		mu.Unlock()
		t.Fatalf("acknowledged case delivered repeat: %#v", bodies)
	}
	mu.Unlock()
	updated, _ := a.store.GetCase(ctx, caseID)
	if updated.Reports != 2 || updated.AcknowledgedAt == nil || updated.Status != CaseOpen {
		t.Fatalf("acknowledged case state = %+v", updated)
	}
	deliveries, _ := a.store.ListDeliveries(ctx, 20)
	for _, d := range deliveries {
		if d.Event == "alert.repeated" {
			t.Fatalf("repeat delivery queued while acknowledged: %+v", d)
		}
	}
	alertsKey := createIntegrationKeyViaUI(t, a, map[string][]string{
		"label": {"Events reader"}, "expiry_days": {"0"}, "integration_scopes": {"alerts.read"},
	})
	code, eventsPage, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/events?since="+strings.ReplaceAll(t0.Format(time.RFC3339), "+", "%2B"), alertsKey, nil)
	if code != http.StatusOK {
		t.Fatalf("integration events = %d %s", code, raw)
	}
	if events, ok := eventsPage["data"].([]any); ok {
		for _, rawEv := range events {
			ev, _ := rawEv.(map[string]any)
			if ev["eventKey"] == "alert.repeated" {
				data, _ := ev["data"].(map[string]any)
				if data["alertCaseId"] == "alc_"+itoa(caseID) {
					t.Fatalf("acknowledged repeat exposed by integration events: %s", raw)
				}
			}
		}
	}

	// Resolution is still delivered and exposed.
	if err := a.store.ResolveCaseByID(ctx, caseID, "Closed by hand", "manual", "fixed", t0.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	srv.syncCaseEventNotifications(ctx, t0.Add(7*time.Minute))
	srv.processDeliveries(ctx, t0.Add(7*time.Minute))
	mu.Lock()
	if len(bodies) != 2 || bodies[1]["eventKey"] != "alert.resolved" {
		mu.Unlock()
		t.Fatalf("resolved delivery after ack = %#v", bodies)
	}
	mu.Unlock()

	// A new incident clears acknowledgement and its repeats deliver again.
	raiseFailed("ack-suppress:reopen", "run-3", t0.Add(8*time.Minute))
	raiseFailed("ack-suppress:repeat-2", "run-4", t0.Add(9*time.Minute))
	srv.syncCaseEventNotifications(ctx, t0.Add(10*time.Minute))
	srv.processDeliveries(ctx, t0.Add(10*time.Minute))
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 4 || bodies[2]["eventKey"] != "alert.opened" || bodies[3]["eventKey"] != "alert.repeated" {
		t.Fatalf("reopened incident deliveries = %#v", bodies)
	}
}

package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func createIntegrationKeyViaUI(t *testing.T, a *testApp, values map[string][]string) string {
	t.Helper()
	resp, page := a.postForm("/settings/integration-keys", values, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Integration API key created") {
		t.Fatalf("create integration key failed: %d %.300s", resp.StatusCode, page)
	}
	m := apiKeyPattern.FindSubmatch(page)
	if m == nil {
		t.Fatal("integration key not shown once")
	}
	return string(m[1])
}

func integrationReq(t *testing.T, a *testApp, method, path, token string, body any) (int, map[string]any, string) {
	t.Helper()
	var buf io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		buf = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.url(path), buf)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var parsed map[string]any
	_ = json.Unmarshal(raw, &parsed)
	return resp.StatusCode, parsed, string(raw)
}

func TestIntegrationAPIScopesExpiryAndAcknowledge(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "int-machine", "Integration Box")
	seedMachine(t, a.store, t0, "int-other", "Other Integration Box")
	resp, _ := a.postForm("/cases/enable", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable cases = %d", resp.StatusCode)
	}
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0.Add(time.Hour))
	ingestCaseRun(t, a, m, "DB-2", "Photos", "Success", t0.Add(2*time.Hour))
	cases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	if len(cases) != 1 || cases[0].Problem != "backup_failed" {
		t.Fatalf("open cases = %+v", cases)
	}
	caseID := cases[0].ID

	// Missing and invalid keys get a JSON 401.
	code, parsed, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/identity", "", nil)
	if code != http.StatusUnauthorized || parsed["error"] == nil {
		t.Fatalf("identity without key = %d %s", code, raw)
	}
	code, _, _ = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines", "dci_wrong", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("bad key = %d", code)
	}

	machinesKey := createIntegrationKeyViaUI(t, a, map[string][]string{
		"label": {"RMM"}, "expiry_days": {"30"}, "integration_scopes": {"machines.read"},
	})
	if !strings.HasPrefix(machinesKey, "dci_") {
		t.Fatalf("integration key = %q", machinesKey)
	}
	code, ident, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/identity", machinesKey, nil)
	if code != http.StatusOK || ident["organizationId"] != "local" {
		t.Fatalf("identity = %d %s", code, raw)
	}
	scopes, _ := ident["scopes"].([]any)
	if len(scopes) != 1 || scopes[0] != "machines.read" {
		t.Fatalf("identity scopes = %#v", ident["scopes"])
	}

	// Machines list is paginated and includes backups and open alert counts.
	code, page, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/machines?limit=1", machinesKey, nil)
	if code != http.StatusOK {
		t.Fatalf("machines = %d %s", code, raw)
	}
	data, _ := page["data"].([]any)
	if len(data) != 1 || page["nextCursor"] == nil || page["asOf"] == nil {
		t.Fatalf("machines page = %s", raw)
	}
	cursor, _ := page["nextCursor"].(string)
	code, page2, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/machines?limit=1&cursor="+url.QueryEscape(cursor), machinesKey, nil)
	if code != http.StatusOK {
		t.Fatalf("second machines page = %d %s", code, raw)
	}
	data2, _ := page2["data"].([]any)
	if len(data2) != 1 || page2["nextCursor"] != nil {
		t.Fatalf("second machines page = %s", raw)
	}
	code, _, _ = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines?limit=0", machinesKey, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid limit = %d", code)
	}
	code, _, _ = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines?cursor=bad", machinesKey, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid cursor = %d", code)
	}

	// Machines-read key can read one machine but not alerts, events or acknowledge.
	code, detail, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/machines/int-machine", machinesKey, nil)
	if code != http.StatusOK {
		t.Fatalf("machine detail = %d %s", code, raw)
	}
	machine := detail["machine"].(map[string]any)
	if machine["id"] != "int-machine" || machine["name"] != "Integration Box" || machine["openAlertCount"].(float64) != 1 {
		t.Fatalf("machine detail = %s", raw)
	}
	backups, _ := machine["backups"].([]any)
	if len(backups) != 2 {
		t.Fatalf("machine backups = %#v", machine["backups"])
	}
	if alerts, _ := detail["openAlerts"].([]any); len(alerts) != 0 {
		t.Fatalf("openAlerts leaked without alerts.read: %#v", detail["openAlerts"])
	}
	if machine["lastSuccessfulBackupAt"] == nil {
		t.Fatalf("missing lastSuccessfulBackupAt = %s", raw)
	}
	if code, _, _ = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines/missing", machinesKey, nil); code != http.StatusNotFound {
		t.Fatalf("missing machine = %d", code)
	}
	if code, _, _ = integrationReq(t, a, http.MethodGet, "/integrations/v1/alerts", machinesKey, nil); code != http.StatusForbidden {
		t.Fatalf("alerts with machines key = %d", code)
	}
	if code, _, _ = integrationReq(t, a, http.MethodGet, "/integrations/v1/events", machinesKey, nil); code != http.StatusForbidden {
		t.Fatalf("events with machines key = %d", code)
	}

	// Alerts-read key can read alerts/events and machine details with open alerts.
	alertsKey := createIntegrationKeyViaUI(t, a, map[string][]string{
		"label": {"PSA read"}, "expiry_days": {"0"}, "integration_scopes": {"machines.read", "alerts.read"},
	})
	code, detail, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines/int-machine", alertsKey, nil)
	if code != http.StatusOK {
		t.Fatalf("machine detail alerts key = %d %s", code, raw)
	}
	if alerts, _ := detail["openAlerts"].([]any); len(alerts) != 1 {
		t.Fatalf("openAlerts with alerts.read = %s", raw)
	}
	code, alertsPage, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/alerts?state=open&machineId=int-machine", alertsKey, nil)
	if code != http.StatusOK {
		t.Fatalf("alerts = %d %s", code, raw)
	}
	alerts, _ := alertsPage["data"].([]any)
	if len(alerts) != 1 {
		t.Fatalf("alerts data = %s", raw)
	}
	alert := alerts[0].(map[string]any)
	if alert["id"] != "alc_"+itoa(caseID) || alert["kind"] != "BackupFailed" || alert["state"] != "Open" || alert["machineId"] != "int-machine" {
		t.Fatalf("alert DTO = %s", raw)
	}
	if code, _, _ = integrationReq(t, a, http.MethodGet, "/integrations/v1/alerts?state=bad", alertsKey, nil); code != http.StatusBadRequest {
		t.Fatalf("bad alert state = %d", code)
	}
	if code, _, _ = integrationReq(t, a, http.MethodPost, "/integrations/v1/alerts/alc_"+itoa(caseID)+"/acknowledge", alertsKey, map[string]string{"reference": "T-1"}); code != http.StatusForbidden {
		t.Fatalf("ack without scope = %d", code)
	}

	// Alerts-acknowledge key can acknowledge; result and event payload carry reference fields.
	ackKey := createIntegrationKeyViaUI(t, a, map[string][]string{
		"label": {"PSA ack"}, "expiry_days": {"90"}, "integration_scopes": {"alerts.read", "alerts.acknowledge"},
	})
	code, ack, raw := integrationReq(t, a, http.MethodPost, "/integrations/v1/alerts/alc_"+itoa(caseID)+"/acknowledge", ackKey, map[string]string{"reference": "INC-42", "note": "Looking"})
	if code != http.StatusOK || ack["acknowledgedReference"] != "INC-42" || ack["acknowledgedBy"] != "Integration" {
		t.Fatalf("acknowledge = %d %s", code, raw)
	}
	if code, _, _ = integrationReq(t, a, http.MethodPost, "/integrations/v1/alerts/alc_99999/acknowledge", ackKey, map[string]string{}); code != http.StatusNotFound {
		t.Fatalf("ack missing case = %d", code)
	}
	code, eventsPage, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/events?since="+url.QueryEscape(t0.Format(time.RFC3339)), ackKey, nil)
	if code != http.StatusOK {
		t.Fatalf("events = %d %s", code, raw)
	}
	if _, hasMore := eventsPage["hasMore"]; !hasMore {
		t.Fatalf("events missing hasMore: %s", raw)
	}
	events, _ := eventsPage["data"].([]any)
	if len(events) == 0 {
		t.Fatalf("no integration events: %s", raw)
	}
	foundOpened := false
	for _, rawEv := range events {
		ev := rawEv.(map[string]any)
		key, _ := ev["eventKey"].(string)
		data, _ := ev["data"].(map[string]any)
		if key == "alert.opened" && data["alertCaseId"] == "alc_"+itoa(caseID) {
			foundOpened = true
			if data["openedAt"] == nil || data["sourceEventKey"] == nil || data["sourceId"] == nil {
				t.Fatalf("opened event missing fields: %s", raw)
			}
		}
	}
	if !foundOpened {
		t.Fatalf("alert.opened event missing: %s", raw)
	}

	// Resolved alerts expose resolvedBy and produce alert.resolved event data.
	if err := a.store.ResolveCaseByID(ctx, caseID, "Closed by hand", "manual", "fixed", t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	code, resolvedPage, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/alerts?state=resolved", alertsKey, nil)
	if code != http.StatusOK {
		t.Fatalf("resolved alerts = %d %s", code, raw)
	}
	resolved, _ := resolvedPage["data"].([]any)
	if len(resolved) != 1 || resolved[0].(map[string]any)["resolvedBy"] != "Manual" || resolved[0].(map[string]any)["state"] != "Resolved" {
		t.Fatalf("resolved alert = %s", raw)
	}
	code, eventsPage, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/events?since="+url.QueryEscape(t0.Add(2*time.Hour).Format(time.RFC3339)), alertsKey, nil)
	if code != http.StatusOK {
		t.Fatalf("events after resolve = %d %s", code, raw)
	}
	events, _ = eventsPage["data"].([]any)
	foundResolved := false
	for _, rawEv := range events {
		ev := rawEv.(map[string]any)
		data, _ := ev["data"].(map[string]any)
		if ev["eventKey"] == "alert.resolved" && data["alertCaseId"] == "alc_"+itoa(caseID) {
			foundResolved = true
			if data["resolvedBy"] != "Manual" || data["openedAt"] == nil || data["sourceId"] != nil {
				t.Fatalf("resolved event fields = %#v", ev)
			}
		}
	}
	if !foundResolved {
		t.Fatalf("alert.resolved event missing: %s", raw)
	}

	// Expired and revoked keys are rejected.
	past := time.Now().UTC().Add(-time.Hour)
	expiredRaw := "dci_expired-key"
	if _, err := a.store.CreateAPIKey(ctx, APIKey{
		Label: "Expired", Prefix: "dci_expired", Scope: "machines.read", ExpiresAt: &past,
	}, sha256Hex(expiredRaw), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := integrationReq(t, a, http.MethodGet, "/integrations/v1/machines", expiredRaw, nil); code != http.StatusUnauthorized {
		t.Fatalf("expired key accepted: %d", code)
	}
	keys, _ := a.store.ListAPIKeys(ctx)
	var ackKeyID int64
	for _, k := range keys {
		if k.Label == "PSA ack" {
			ackKeyID = k.ID
		}
	}
	resp, _ = a.postForm("/settings/api-keys/"+itoa(ackKeyID)+"/revoke", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke integration key = %d", resp.StatusCode)
	}
	if code, _, _ := integrationReq(t, a, http.MethodGet, "/integrations/v1/identity", ackKey, nil); code != http.StatusUnauthorized {
		t.Fatalf("revoked key accepted: %d", code)
	}
	// Settings lists integration keys separately from read/upload keys.
	resp, settingsPage := a.get("/settings")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(settingsPage), "RMM") || !strings.Contains(string(settingsPage), "PSA ack") {
		t.Fatalf("settings integration keys list = %d", resp.StatusCode)
	}
}

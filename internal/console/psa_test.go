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

func TestPSAInboundTicketCallback(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "psa-cb-machine", "Callback NAS")
	if _, _, err := a.store.RaiseAlert(ctx, Alert{
		Fingerprint: "psa-cb:open", Kind: "backup_failed", Severity: "error", MachineID: m.ID,
		BackupID: "DB-1", BackupName: "Docs", RunID: "run-cb-1", Title: "Backup failed: Docs",
	}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	cases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	if len(cases) != 1 {
		t.Fatalf("cases = %+v", cases)
	}
	caseID := cases[0].ID
	if err := a.store.SetCaseTicket(ctx, caseID, "Acme Helpdesk", "T-777", "https://psa.example/tickets/777", t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	resp, page := a.postForm("/settings/psa", map[string][]string{
		"psa_enabled": {"0"}, "psa_provider_name": {"Acme Helpdesk"}, "psa_url": {""},
		"psa_callback_secret": {"callback-secret"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "PSA ticketing settings saved") {
		t.Fatalf("save callback secret = %d %.300s", resp.StatusCode, page)
	}
	if strings.Contains(string(page), "callback-secret") {
		t.Fatal("PSA callback secret rendered back into HTML")
	}
	if !strings.Contains(string(page), "/integrations/psa/callback") {
		t.Fatal("PSA callback URL missing from settings")
	}
	if psa := a.app.psaSettings(ctx); !psa.CallbackSecretSaved {
		t.Fatalf("callback secret not stored: %+v", psa)
	}

	postCallback := func(secret string, payload any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(payload)
		req, err := http.NewRequest(http.MethodPost, a.url("/integrations/psa/callback"), strings.NewReader(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if secret != "" {
			req.Header.Set("X-PSA-Secret", secret)
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if code, _ := postCallback("", map[string]any{"event": "ticket.closed", "ticketRef": "T-777"}); code != http.StatusUnauthorized {
		t.Fatalf("callback without secret = %d", code)
	}
	if code, _ := postCallback("wrong", map[string]any{"event": "ticket.closed", "ticketRef": "T-777"}); code != http.StatusUnauthorized {
		t.Fatalf("callback with wrong secret = %d", code)
	}
	if code, _ := postCallback("callback-secret", map[string]any{"event": "bogus", "ticketRef": "T-777"}); code != http.StatusBadRequest {
		t.Fatalf("unsupported callback event = %d", code)
	}
	if code, _ := postCallback("callback-secret", map[string]any{"event": "ticket.closed", "ticketRef": "T-missing"}); code != http.StatusNotFound {
		t.Fatalf("missing ticket callback = %d", code)
	}
	code, body := postCallback("callback-secret", map[string]any{"event": "ticket.closed", "ticketRef": "T-777", "note": "closed in PSA"})
	if code != http.StatusOK || !strings.Contains(body, `"acknowledgedBy":"Ticket"`) || !strings.Contains(body, `"acknowledgedReference":"T-777"`) {
		t.Fatalf("ticket.closed callback = %d %s", code, body)
	}
	updated, _ := a.store.GetCase(ctx, caseID)
	if updated.AcknowledgedBy != "Ticket" || updated.AcknowledgedRef != "T-777" || updated.AcknowledgedAt == nil {
		t.Fatalf("case after callback = %+v", updated)
	}
	events, _ := a.store.ListCaseEvents(ctx, caseID, 20)
	foundAck := false
	for _, ev := range events {
		if ev.Kind == caseAcknowledged && strings.Contains(ev.Detail, "Ticket") && strings.Contains(ev.Detail, "T-777") {
			foundAck = true
		}
	}
	if !foundAck {
		t.Fatalf("callback acknowledgement not in case timeline: %+v", events)
	}
	// alertCaseId can identify the case directly and comment events return ignored.
	code, body = postCallback("callback-secret", map[string]any{"event": "ticket.acknowledged", "alertCaseId": "alc_" + itoa(caseID), "reference": "WEB-2"})
	if code != http.StatusOK || !strings.Contains(body, `"acknowledgedReference":"WEB-2"`) {
		t.Fatalf("alertCaseId callback = %d %s", code, body)
	}
	code, body = postCallback("callback-secret", map[string]any{"event": "ticket.comment", "ticketRef": "T-777"})
	if code != http.StatusOK || !strings.Contains(body, `"status":"ignored"`) {
		t.Fatalf("ticket.comment callback = %d %s", code, body)
	}
	req, _ := http.NewRequest(http.MethodPost, a.url("/integrations/psa/callback"), strings.NewReader("{bad"))
	req.Header.Set("X-PSA-Secret", "callback-secret")
	badResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid callback JSON = %d", badResp.StatusCode)
	}
}

func TestGenericPSATicketingWebhookLifecycle(t *testing.T) {
	var mu sync.Mutex
	var payloads []map[string]any
	var events, auths []string
	creates := 0
	failMode := false
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var obj map[string]any
		_ = json.Unmarshal(b, &obj)
		mu.Lock()
		fail := failMode
		payloads = append(payloads, obj)
		events = append(events, r.Header.Get("X-PSA-Event"))
		auths = append(auths, r.Header.Get("Authorization"))
		if obj["event"] == "ticket.create" {
			creates++
		}
		createNo := creates
		mu.Unlock()
		if fail {
			http.Error(w, "psa down", http.StatusInternalServerError)
			return
		}
		if obj["event"] == "ticket.create" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ticketRef": "T-" + itoa(int64(100*createNo)),
				"ticketUrl": "https://psa.example/tickets/" + itoa(int64(100*createNo)),
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer receiver.Close()

	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "psa-machine", "PSA NAS")
	m2 := seedMachine(t, a.store, t0, "psa-retry-machine", "Retry NAS")

	_, page := a.postForm("/settings/psa", map[string][]string{
		"psa_enabled": {"1"}, "psa_provider_name": {"Acme Helpdesk"}, "psa_url": {"ftp://invalid"}, "psa_token": {"psa-secret"},
	}, true)
	if !strings.Contains(string(page), "Enter a valid http/https PSA webhook URL") {
		t.Fatalf("invalid PSA URL accepted")
	}
	resp, page := a.postForm("/settings/psa", map[string][]string{
		"psa_enabled": {"1"}, "psa_provider_name": {"Acme Helpdesk"}, "psa_url": {receiver.URL}, "psa_token": {"psa-token"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "PSA ticketing settings saved") {
		t.Fatalf("save PSA settings = %d %.300s", resp.StatusCode, page)
	}
	if strings.Contains(string(page), "psa-token") {
		t.Fatal("PSA token rendered back into HTML")
	}
	if !strings.Contains(string(page), receiver.URL) || !strings.Contains(string(page), "PSA ticketing webhook") {
		t.Fatal("PSA settings panel missing webhook config")
	}
	psa := a.app.psaSettings(ctx)
	if !psa.Enabled || psa.ProviderName != "Acme Helpdesk" || psa.URL != receiver.URL || !psa.TokenSaved {
		t.Fatalf("stored PSA settings = %+v", psa)
	}

	raiseFailed := func(machineID, fp, runID, backupID, backupName string, at time.Time) {
		t.Helper()
		if _, _, err := a.store.RaiseAlert(ctx, Alert{
			Fingerprint: fp, Kind: "backup_failed", Severity: "error", MachineID: machineID,
			BackupID: backupID, BackupName: backupName, RunID: runID,
			Title: "Backup failed: " + backupName, Detail: "boom",
		}, at); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{store: a.store, log: testLogger(), hub: a.app.hub, cfg: a.app.cfg}
	raiseFailed(m.ID, "psa:open", "run-psa-1", "DB-1", "Main Docs", t0.Add(time.Minute))
	srv.syncPSACaseEvents(ctx, t0.Add(2*time.Minute))
	srv.processPSATicketEvents(ctx, t0.Add(2*time.Minute))
	mu.Lock()
	if len(payloads) != 1 || events[0] != "ticket.create" || auths[0] != "Bearer psa-token" {
		mu.Unlock()
		t.Fatalf("initial ticket create = events=%v auth=%v payloads=%v", events, auths, payloads)
	}
	first := payloads[0]
	mu.Unlock()
	if first["alertCaseId"] == nil || first["incident"].(float64) != 1 || first["kind"] != "BackupFailed" ||
		first["machineName"] != "PSA NAS" || first["backupName"] != "Main Docs" ||
		first["sourceEventKey"] != "backupreport.received.failed" || first["sourceId"] != "run-psa-1" {
		t.Fatalf("ticket create payload = %#v", first)
	}
	cases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	if len(cases) != 1 {
		t.Fatalf("cases = %+v", cases)
	}
	caseID := cases[0].ID
	updated, _ := a.store.GetCase(ctx, caseID)
	if updated.TicketRef != "T-100" || updated.TicketURL != "https://psa.example/tickets/100" || updated.TicketProvider != "Acme Helpdesk" {
		t.Fatalf("case ticket fields = %+v", updated)
	}
	resp, page = a.get("/cases/" + itoa(caseID))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "T-100") || !strings.Contains(string(page), "https://psa.example/tickets/100") {
		t.Fatalf("case page missing ticket link = %d", resp.StatusCode)
	}

	// A repeated report adds a comment with the saved ticket reference.
	raiseFailed(m.ID, "psa:repeat", "run-psa-2", "DB-1", "Main Docs", t0.Add(3*time.Minute))
	srv.syncPSACaseEvents(ctx, t0.Add(4*time.Minute))
	srv.processPSATicketEvents(ctx, t0.Add(4*time.Minute))
	mu.Lock()
	if len(payloads) != 2 || events[1] != "ticket.comment" || payloads[1]["ticketRef"] != "T-100" {
		mu.Unlock()
		t.Fatalf("repeat ticket comment = events=%v payloads=%v", events, payloads)
	}
	mu.Unlock()

	// Acknowledged repeats are counted but send no comment.
	if err := a.store.AcknowledgeCase(ctx, caseID, "administrator", "INC-9", t0.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	raiseFailed(m.ID, "psa:repeat-ack", "run-psa-3", "DB-1", "Main Docs", t0.Add(6*time.Minute))
	srv.syncPSACaseEvents(ctx, t0.Add(7*time.Minute))
	srv.processPSATicketEvents(ctx, t0.Add(7*time.Minute))
	mu.Lock()
	if len(payloads) != 2 {
		mu.Unlock()
		t.Fatalf("acknowledged repeat sent comment: %v", payloads)
	}
	mu.Unlock()

	// Resolution closes the ticket even after acknowledgement.
	if err := a.store.ResolveCaseByID(ctx, caseID, "Closed by hand", "manual", "fixed", t0.Add(8*time.Minute)); err != nil {
		t.Fatal(err)
	}
	srv.syncPSACaseEvents(ctx, t0.Add(9*time.Minute))
	srv.processPSATicketEvents(ctx, t0.Add(9*time.Minute))
	mu.Lock()
	if len(payloads) != 3 || events[2] != "ticket.close" || payloads[2]["ticketRef"] != "T-100" || payloads[2]["resolvedBy"] != "Manual" {
		mu.Unlock()
		t.Fatalf("ticket close = events=%v payloads=%v", events, payloads)
	}
	mu.Unlock()

	// A new incident creates a fresh ticket and clears the previous reference.
	raiseFailed(m.ID, "psa:reopen", "run-psa-4", "DB-1", "Main Docs", t0.Add(10*time.Minute))
	srv.syncPSACaseEvents(ctx, t0.Add(11*time.Minute))
	srv.processPSATicketEvents(ctx, t0.Add(11*time.Minute))
	mu.Lock()
	if len(payloads) != 4 || events[3] != "ticket.create" || payloads[3]["incident"].(float64) != 2 || payloads[3]["ticketRef"] != nil {
		mu.Unlock()
		t.Fatalf("reopened ticket create = events=%v payloads=%v", events, payloads)
	}
	mu.Unlock()
	updated, _ = a.store.GetCase(ctx, caseID)
	if updated.TicketRef != "T-200" {
		t.Fatalf("reopened ticket ref = %q", updated.TicketRef)
	}

	// Failed deliveries retry on backoff and later succeed, linking the ticket.
	mu.Lock()
	failMode = true
	mu.Unlock()
	raiseFailed(m2.ID, "psa:retry", "run-psa-retry", "DB-2", "Retry Docs", t0.Add(12*time.Minute))
	srv.syncPSACaseEvents(ctx, t0.Add(13*time.Minute))
	srv.processPSATicketEvents(ctx, t0.Add(13*time.Minute))
	retryCases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	var retryCase AlertCase
	for _, c := range retryCases {
		if c.MachineID == m2.ID {
			retryCase = c
		}
	}
	if retryCase.ID == 0 || retryCase.TicketRef != "" {
		t.Fatalf("failed ticket delivery linked ref: %+v", retryCase)
	}
	mu.Lock()
	failMode = false
	mu.Unlock()
	srv.processPSATicketEvents(ctx, t0.Add(16*time.Minute))
	retryCase, _ = a.store.GetCase(ctx, retryCase.ID)
	if retryCase.TicketRef != "T-400" {
		t.Fatalf("retry did not link ticket: %+v", retryCase)
	}

	// Disabling PSA stops queueing new ticket events.
	resp, _ = a.postForm("/settings/psa", map[string][]string{
		"psa_enabled": {"0"}, "psa_provider_name": {"Acme Helpdesk"}, "psa_url": {receiver.URL},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable PSA = %d", resp.StatusCode)
	}
	mu.Lock()
	before := len(payloads)
	mu.Unlock()
	raiseFailed(m.ID, "psa:disabled", "run-psa-5", "DB-9", "Disabled Docs", t0.Add(20*time.Minute))
	srv.syncPSACaseEvents(ctx, t0.Add(21*time.Minute))
	srv.processPSATicketEvents(ctx, t0.Add(21*time.Minute))
	mu.Lock()
	defer mu.Unlock()
	if len(payloads) != before {
		t.Fatalf("disabled PSA still sent events: %d -> %d", before, len(payloads))
	}
}

package console

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func completionPayload(machineID, machineName, backupID, backupName, result string, begin time.Time) map[string]any {
	return map[string]any{
		"Data": map[string]any{
			"MainOperation": "Backup", "ParsedResult": result,
			"BeginTime": begin.Format(time.RFC3339Nano), "EndTime": begin.Add(2 * time.Minute).Format(time.RFC3339Nano),
			"Duration": "00:02:00", "Version": "2.4.1.2",
			"ExaminedFiles": 42, "SizeOfExaminedFiles": 4096,
			"WarningsActualLength": 1, "ErrorsActualLength": 0,
			"Warnings": []string{"one file was skipped"},
			"BackendStatistics": map[string]any{
				"BytesUploaded": 1024, "KnownFileSize": 8192, "BackupListCount": 3, "Version": "2.4.1.2",
			},
		},
		"Extra": map[string]any{
			"OperationName": "Backup", "machine-id": machineID, "machine-name": machineName,
			"backup-id": backupID, "backup-name": backupName,
		},
		"LogLines": []string{
			"[Info] Backups to consider: 2026-12-25 10:00:00, 2026-12-24 10:00:00, 2026-12-23 10:00:00",
			"[Info] All backups to delete: 2026-12-23 10:00:00",
		},
		"Exception": nil,
	}
}

func TestCompletionMetricsAlertsAndResolution(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, s, t0, "reported-metrics", "Metrics NAS")

	body, _ := json.Marshal(completionPayload("reported-metrics", "Metrics NAS", "DB-1", "Documents", "Warning", t0))
	run, _, err := s.IngestCompletion(ctx, m.ID, body, t0.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != RunWarning || run.StorageBytes != 8192 || run.UploadedBytes != 1024 || run.AvailableCount != 3 {
		t.Fatalf("metrics not captured: %+v", run)
	}
	if run.FilesTotal != 42 || run.BytesTotal != 4096 || run.FilesProcessed != 42 || run.BytesProcessed != 4096 || run.WarningsCount != 1 || len(run.Warnings) != 1 {
		t.Fatalf("file/warning metrics not captured: %+v", run)
	}
	if len(run.AvailableVersions) != 2 || run.AvailableVersions[0] != "2026-12-25T10:00:00Z" {
		t.Fatalf("available versions = %#v", run.AvailableVersions)
	}
	alerts, err := s.ListAlerts(ctx, AlertFilter{})
	if err != nil || len(alerts) != 1 || alerts[0].Kind != "backup_warning" {
		t.Fatalf("alerts = %#v, err=%v", alerts, err)
	}

	okBody, _ := json.Marshal(completionPayload("reported-metrics", "Metrics NAS", "DB-1", "Documents", "Success", t0.Add(time.Hour)))
	// Clear the warning fields so the success run is a clean success.
	var okMap map[string]any
	_ = json.Unmarshal(okBody, &okMap)
	data := okMap["Data"].(map[string]any)
	data["WarningsActualLength"] = 0
	data["Warnings"] = []string{}
	okBody, _ = json.Marshal(okMap)
	run2, _, err := s.IngestCompletion(ctx, m.ID, okBody, t0.Add(time.Hour+time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if run2.Status != RunSuccess {
		t.Fatalf("success run status = %s", run2.Status)
	}
	alerts, _ = s.ListAlerts(ctx, AlertFilter{})
	if len(alerts) != 0 {
		t.Fatalf("success should resolve open job alerts: %#v", alerts)
	}
	history, _ := s.ListAlerts(ctx, AlertFilter{IncludeResolved: true})
	if len(history) != 1 || history[0].Status != AlertResolved {
		t.Fatalf("resolved history = %#v", history)
	}
}

func TestOverdueAlertRaisesAndResolves(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, s, t0, "reported-overdue", "Overdue NAS")
	body, _ := json.Marshal(completionPayload("reported-overdue", "Overdue NAS", "DB-1", "Docs", "Success", t0))
	var mp map[string]any
	_ = json.Unmarshal(body, &mp)
	d := mp["Data"].(map[string]any)
	d["WarningsActualLength"], d["Warnings"] = 0, []string{}
	body, _ = json.Marshal(mp)
	if _, _, err := s.IngestCompletion(ctx, m.ID, body, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	rule := JobRule{MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", NotifyMode: NotifyErrors, ScheduleMinutes: 60, ToleranceMinutes: 15}
	if err := s.SetJobRule(ctx, rule, t0); err != nil {
		t.Fatal(err)
	}
	srv := &Server{store: s, log: testLogger()}
	// 10:02 end + 60m + 15m = 11:17 deadline.
	srv.checkOverdueAlerts(ctx, time.Date(2026, 12, 27, 11, 10, 0, 0, time.UTC))
	alerts, _ := s.ListAlerts(ctx, AlertFilter{})
	if len(alerts) != 0 {
		t.Fatalf("not overdue yet: %#v", alerts)
	}
	srv.checkOverdueAlerts(ctx, time.Date(2026, 12, 27, 11, 20, 0, 0, time.UTC))
	alerts, _ = s.ListAlerts(ctx, AlertFilter{})
	if len(alerts) != 1 || alerts[0].Kind != "backup_overdue" {
		t.Fatalf("overdue alert = %#v", alerts)
	}
	srv.checkOverdueAlerts(ctx, time.Date(2026, 12, 27, 11, 10, 0, 0, time.UTC))
	alerts, _ = s.ListAlerts(ctx, AlertFilter{})
	if len(alerts) != 0 {
		t.Fatalf("overdue alert should resolve when no longer overdue: %#v", alerts)
	}
}

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestNotificationWebhookSigningAndRetry(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	status := http.StatusInternalServerError
	var bodies [][]byte
	var sigs []string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, b)
		sigs = append(sigs, r.Header.Get("X-DupliConsole-Signature"))
		st := status
		mu.Unlock()
		w.WriteHeader(st)
	}))
	defer receiver.Close()

	a := newTestApp(t, "")
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	secret := "whsec_test"
	if err := a.app.setSecretSetting(ctx, "notify.webhook.secret", secret); err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.CreateWebhook(ctx, Webhook{
		Name: "Retry webhook", Preset: "generic", URL: receiver.URL, Enabled: true, Headers: map[string]string{},
		BodyTemplate: `{"Title":"{{title}}","Detail":"{{detail}}"}`,
	}, now); err != nil {
		t.Fatal(err)
	}
	if n := a.app.notificationSettings(ctx); n.DefaultLevel != NotifyError {
		t.Fatalf("default notification level = %q", n.DefaultLevel)
	}
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "test:webhook", Kind: "backup_failed", Severity: "error", Title: "Backup failed: Docs", Detail: "boom"}, now); err != nil {
		t.Fatal(err)
	}
	a.app.syncAlertNotifications(ctx, now)
	a.app.processDeliveries(ctx, now)
	due, _ := a.store.ListDeliveries(ctx, 10)
	if len(due) != 1 || due[0].Attempts != 1 || due[0].Status != "pending" {
		t.Fatalf("failed delivery should be pending for retry: %#v", due)
	}
	mu.Lock()
	status = http.StatusOK
	mu.Unlock()
	a.app.processDeliveries(ctx, now.Add(10*time.Minute))
	due, _ = a.store.ListDeliveries(ctx, 10)
	if len(due) != 1 || due[0].Status != "sent" {
		t.Fatalf("retry should succeed: %#v", due)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("receiver calls = %d", len(bodies))
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(bodies[1])
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sigs[1] != want {
		t.Fatalf("signature = %q, want %q", sigs[1], want)
	}
	var payload notificationPayload
	if err := json.Unmarshal(bodies[1], &payload); err != nil || payload.Title != "Backup failed: Docs" {
		t.Fatalf("webhook payload = %s, err=%v", bodies[1], err)
	}
}

func TestMonitoringProfilesChangedFilesAndSlowBackup(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	t0 := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	m := seedMachine(t, s, t0.Add(-time.Hour), "reported-monitor", "Monitor NAS")
	rule := JobRule{
		MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", NotifyMode: NotifyError,
		ModifiedFilesThreshold: 5, DurationAlertPercent: 50, ToleranceMinutes: 60,
	}
	if err := s.SetJobRule(ctx, rule, t0); err != nil {
		t.Fatal(err)
	}
	makeRun := func(index int, minutes int, modified, added, deleted int64) Run {
		begin := t0.Add(time.Duration(index) * 2 * time.Hour)
		body, _ := json.Marshal(completionPayload("reported-monitor", "Monitor NAS", "DB-1", "Docs", "Success", begin))
		var mp map[string]any
		_ = json.Unmarshal(body, &mp)
		data := mp["Data"].(map[string]any)
		data["WarningsActualLength"], data["Warnings"] = 0, []string{}
		data["ModifiedFiles"], data["AddedFiles"], data["DeletedFiles"] = modified, added, deleted
		data["EndTime"] = begin.Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339Nano)
		body, _ = json.Marshal(mp)
		run, _, err := s.IngestCompletion(ctx, m.ID, body, begin.Add(time.Duration(minutes)*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	srv := &Server{store: s, log: testLogger()}
	run1 := makeRun(0, 1, 2, 0, 0)
	if run1.ModifiedFiles != 2 {
		t.Fatalf("modified files not captured: %+v", run1)
	}
	srv.checkMonitoringAlerts(ctx, t0.Add(3*time.Hour))
	if alerts, _ := s.ListAlerts(ctx, AlertFilter{}); len(alerts) != 0 {
		t.Fatalf("normal run raised alerts: %#v", alerts)
	}
	run2 := makeRun(1, 3, 8, 2, 0)
	if run2.ModifiedFiles != 10 {
		t.Fatalf("changed files should sum modified+added+deleted: %d", run2.ModifiedFiles)
	}
	srv.checkMonitoringAlerts(ctx, t0.Add(5*time.Hour))
	alerts, _ := s.ListAlerts(ctx, AlertFilter{})
	kinds := map[string]bool{}
	for _, a := range alerts {
		kinds[a.Kind] = true
	}
	if len(alerts) != 2 || !kinds["backup_changed_files"] || !kinds["backup_slow"] {
		t.Fatalf("monitoring alerts = %#v", alerts)
	}
	makeRun(2, 1, 1, 0, 0)
	srv.checkMonitoringAlerts(ctx, t0.Add(7*time.Hour))
	alerts, _ = s.ListAlerts(ctx, AlertFilter{})
	if len(alerts) != 0 {
		t.Fatalf("normal run should resolve monitoring alerts: %#v", alerts)
	}
	history, _ := s.ListAlerts(ctx, AlertFilter{IncludeResolved: true})
	if len(history) != 2 {
		t.Fatalf("resolved history = %#v", history)
	}
}

func TestDirectConnectorCollectAndRemoteActions(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	report, _ := json.Marshal(completionPayload("reported-api", "FakeNAS", "DB-1", "Documents", "Success", t0))
	var reportMap map[string]any
	_ = json.Unmarshal(report, &reportMap)
	d := reportMap["Data"].(map[string]any)
	d["WarningsActualLength"], d["Warnings"] = 0, []string{}
	report, _ = json.Marshal(reportMap)

	var mu sync.Mutex
	started, stopped := false, false
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/auth/login" && r.Method == http.MethodPost:
			var body struct{ Password string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Password != "secret-pass" {
				http.Error(w, "bad password", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"AccessToken":"api-token"}`))
		case r.Method == http.MethodGet && r.URL.Path != "/api/v1/auth/login" && r.Header.Get("Authorization") != "Bearer api-token":
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case r.URL.Path == "/api/v1/systeminfo":
			_, _ = w.Write([]byte(`{"MachineName":"FakeNAS","ServerVersion":"2.4.1.2"}`))
		case r.URL.Path == "/api/v1/backups":
			_, _ = w.Write([]byte(`[{"Backup":{"ID":"DB-1","Name":"Documents"},"Schedule":{"Repeat":"1D","Time":"2026-12-27T03:30:00Z","Rule":"mon,Wed,Fri"}}]`))
		case r.URL.Path == "/api/v1/backup/DB-1/log":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"Message": string(report)}})
		case r.URL.Path == "/api/v1/backup/DB-1/run" && r.Method == http.MethodPost:
			mu.Lock()
			started = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"Status":"OK","ID":77}`))
		case r.URL.Path == "/api/v1/task/77/stop" && r.Method == http.MethodPost:
			mu.Lock()
			stopped = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	a := newTestApp(t, "")
	a.setupAdmin()
	a.app.cfg.EnableRemoteActions = true
	resp, body := a.postForm("/settings/collect", map[string][]string{
		"url": {fake.URL}, "password": {"secret-pass"}, "allow_http": {"1"},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("collect returned %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "FakeNAS") || !strings.Contains(string(body), "Direct Duplicati connection") {
		t.Fatalf("collect did not land on machine page: %.500s", body)
	}
	machine, err := a.store.FindMachineByReportedID(ctx, "reported-api")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := a.store.GetConnector(ctx, machine.ID)
	if err != nil || conn.URL != fake.URL || !strings.HasPrefix(conn.Password, encryptedPrefix) || strings.Contains(conn.Password, "secret-pass") {
		t.Fatalf("connector = %+v, err=%v", conn, err)
	}
	rule, _ := a.store.GetJobRule(ctx, machine.ID, "DB-1")
	if rule.ScheduleMinutes != 1440 || rule.ScheduleTime != "03:30" || rule.ScheduleDays != "Mon,Wed,Fri" {
		t.Fatalf("imported schedule = %+v", rule)
	}
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: machine.ID})
	if len(runs) != 1 || runs[0].StorageBytes != 8192 {
		t.Fatalf("imported runs = %#v", runs)
	}

	// Collecting again must skip the same log rather than duplicate it.
	a.postForm("/settings/collect", map[string][]string{"machine_id": {machine.ID}}, true)
	runs, _ = a.store.ListRuns(ctx, RunFilter{MachineID: machine.ID})
	if len(runs) != 1 {
		t.Fatalf("duplicate collection created runs: %d", len(runs))
	}

	resp, body = a.postForm("/machines/"+machine.ID+"/remote", map[string][]string{"action": {"start"}, "backup_id": {"DB-1"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "accepted the start request") {
		t.Fatalf("start action failed: %d %.300s", resp.StatusCode, body)
	}
	if task := a.app.remoteTask(ctx, machine.ID); task == nil || task.TaskID != 77 {
		t.Fatalf("remote task = %#v", task)
	}
	resp, body = a.postForm("/machines/"+machine.ID+"/remote", map[string][]string{"action": {"cancel"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "accepted the stop request") {
		t.Fatalf("stop action failed: %d %.300s", resp.StatusCode, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if !started || !stopped {
		t.Fatalf("fake Duplicati actions started=%v stopped=%v", started, stopped)
	}
}

func TestDirectImportFlatLogsReattachToActiveMachine(t *testing.T) {
	ctx := context.Background()
	a := newTestApp(t, "")
	a.setupAdmin()
	t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	active := seedMachine(t, a.store, t0.Add(-time.Hour), "reported-flat-agent", "FlatNAS")
	dup, err := a.store.EnsureDirectMachine(ctx, "direct-old-duplicate", "FlatNAS", t0.Add(-30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := a.app.encryptSetting(ctx, "flat-pass")
	if err != nil {
		t.Fatal(err)
	}

	flat := map[string]any{
		"MainOperation": "Backup", "ParsedResult": "Success",
		"BeginTime": t0.Format(time.RFC3339Nano), "EndTime": t0.Add(time.Minute).Format(time.RFC3339Nano),
		"Duration": "00:01:00", "Version": "2.4.1.2", "ExaminedFiles": 10, "SizeOfExaminedFiles": 4096,
		"WarningsActualLength": 0, "ErrorsActualLength": 0, "Warnings": []string{}, "Errors": []string{},
		"Messages": []string{"[Info] Backup completed successfully"},
		"BackendStatistics": map[string]any{
			"BytesUploaded": 100, "KnownFileSize": 5000, "BackupListCount": 2, "Version": "2.4.1.2",
		},
	}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/auth/login":
			_, _ = w.Write([]byte(`{"AccessToken":"flat-token"}`))
		case "/api/v1/systeminfo":
			_, _ = w.Write([]byte(`{"MachineName":"FlatNAS","ServerVersion":"2.4.1.2"}`))
		case "/api/v1/serversettings":
			_, _ = w.Write([]byte(`{}`))
		case "/api/v1/backups":
			_, _ = w.Write([]byte(`[{"Backup":{"ID":"11","Name":"Docs"},"Schedule":{"Repeat":"1D"}}]`))
		case "/api/v1/backup/11/log":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"Type": "Result", "Message": func() string {
				b, _ := json.Marshal(flat)
				return string(b)
			}()}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()
	if err := a.store.SaveConnector(ctx, Connector{MachineID: dup.ID, URL: fake.URL, AllowHTTP: true, Password: enc}, t0); err != nil {
		t.Fatal(err)
	}
	if err := a.store.RevokeMachine(ctx, dup.ID, "duplicate"); err != nil {
		t.Fatal(err)
	}
	resp, body := a.postForm("/settings/collect", map[string][]string{"machine_id": {dup.ID}}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("collect returned %d: %.300s", resp.StatusCode, body)
	}
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: active.ID})
	if len(runs) != 1 {
		t.Fatalf("flat log was not imported on active machine: %d runs, settings=%.300s", len(runs), body)
	}
	if runs[0].BackupID != "DB-11" || runs[0].StorageBytes != 5000 || runs[0].UploadedBytes != 100 || runs[0].FilesTotal != 10 || runs[0].BytesTotal != 4096 || runs[0].Status != RunSuccess {
		t.Fatalf("imported flat run = %+v", runs[0])
	}
	dupRuns, _ := a.store.ListRuns(ctx, RunFilter{MachineID: dup.ID})
	if len(dupRuns) != 0 {
		t.Fatalf("import wrote to revoked duplicate: %d", len(dupRuns))
	}
	if _, err := a.store.GetConnector(ctx, active.ID); err != nil {
		t.Fatalf("connector was not moved to active machine: %v", err)
	}
	if _, err := a.store.GetConnector(ctx, dup.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old connector still exists: %v", err)
	}
	rule, _ := a.store.GetJobRule(ctx, active.ID, "DB-11")
	if rule.ScheduleMinutes != 1440 {
		t.Fatalf("imported schedule = %d", rule.ScheduleMinutes)
	}
}

func TestFeaturePagesRenderAndTagsFilter(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Now().UTC().Add(-time.Hour)
	m := seedMachine(t, a.store, t0, "reported-pages", "Pages NAS")
	if err := a.store.SetMachineProfile(ctx, m.ID, "Office NAS", "In the basement", "Office"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineTags(ctx, m.ID, []string{"#Prod", " nas ", "prod"}); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(completionPayload("reported-pages", "Pages NAS", "DB-1", "Docs", "Warning", t0))
	run, _, err := a.store.IngestCompletion(ctx, m.ID, body, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		path string
		want []string
	}{
		{"/machines", []string{"Last backup", "Destination", "Version", "Details", "Search machines", "Columns"}},
		{"/machines?tag=prod", []string{"Office NAS", "#nas", "#prod"}},
		{"/machines?search=office", []string{"Office NAS"}},
		{"/machines?status=warning&sort=name", []string{"Sort: name", "Office NAS"}},
		{"/users", []string{"Add user", "admin", "Administrator"}},
		{"/machines/" + m.ID, []string{"Profile, group and tags", "Machine notification settings", "Expected every", "Latest job rule", "Office"}},
		{"/jobs/" + run.ID, []string{"Final report", "Source files", "42", "Source size", "4.0 KiB", "Destination email override"}},
		{"/alerts", []string{"Alert Center", "Backup completed with warnings", "Notification deliveries"}},
		{"/alerts?resolved=1", []string{"History"}},
		{"/settings", []string{"Direct Duplicati import", "Notifications", "ntfy", "Webhook", "Destination email", "Default notification level"}},
		{"/?range=7", []string{"Backup operations", "Success rate", "Destination storage", "Uploaded data", "Backup time", "data-chart-value", "Backup outcomes", "independent project"}},
		{"/api/v1/alerts", []string{"backup_warning"}},
		{"/api/v1/stats?range=7", []string{"successRate"}},
	}
	for _, tc := range checks {
		resp, body := a.get(tc.path)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d: %.300s", tc.path, resp.StatusCode, body)
		}
		for _, want := range tc.want {
			if !strings.Contains(string(body), want) {
				t.Fatalf("GET %s missing %q", tc.path, want)
			}
		}
	}
	_, finishedPage := a.get("/jobs/" + run.ID)
	if strings.Contains(string(finishedPage), "Current progress") {
		t.Fatal("completed run still shows the live Current progress panel")
	}
	resp, body := a.postForm("/machines/"+m.ID+"/notification-rule", map[string][]string{
		"notify_level": {"error"}, "email_to": {"machine@example.com"}, "ntfy_topic": {"machine-topic"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Machine notification settings saved") {
		t.Fatalf("machine rule save failed: %d %.300s", resp.StatusCode, body)
	}
	machineRule, _ := a.store.GetMachineNotifyRule(ctx, m.ID)
	if machineRule.NotifyLevel != NotifyError || machineRule.EmailTo != "machine@example.com" || machineRule.NtfyTopic != "machine-topic" {
		t.Fatalf("machine rule = %+v", machineRule)
	}
	resp, body = a.postForm("/jobs/"+run.ID+"/rule", map[string][]string{
		"notify_mode": {"critical"}, "email_to": {"job@example.com"}, "ntfy_topic": {"job-topic"},
		"schedule_minutes": {"1440"}, "tolerance_minutes": {"30"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Backup rule saved") {
		t.Fatalf("job rule save failed: %d %.300s", resp.StatusCode, body)
	}
	jobRule, _ := a.store.GetJobRule(ctx, m.ID, "DB-1")
	if jobRule.NotifyMode != NotifyCritical || jobRule.EmailTo != "job@example.com" || jobRule.NtfyTopic != "job-topic" || jobRule.ScheduleMinutes != 1440 || jobRule.ToleranceMinutes != 30 {
		t.Fatalf("job rule = %+v", jobRule)
	}
}

func TestNotificationHierarchyLevelsAndDestinations(t *testing.T) {
	ctx := context.Background()
	a := newTestApp(t, "")
	a.app.cfg.SMTP = SMTPConfig{Host: "smtp.test", Port: 587, From: "backup@example.test", TLS: true}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if err := a.app.saveNotificationSettings(ctx, NotificationSettings{
		DefaultLevel: NotifyWarning, EmailEnabled: true, SMTPTo: "ops@example.com",
		NtfyEnabled: true, NtfyServer: "https://ntfy.test", NtfyTopic: "global-topic",
	}); err != nil {
		t.Fatal(err)
	}
	a.setupAdmin()
	settingsResp, settingsPage := a.get("/settings")
	if settingsResp.StatusCode != http.StatusOK || !strings.Contains(string(settingsPage), "smtp.test:587") || !strings.Contains(string(settingsPage), "ops@example.com") {
		t.Fatalf("settings should show env SMTP transport and default destination: %d %.500s", settingsResp.StatusCode, settingsPage)
	}
	m1 := seedMachine(t, a.store, now, "reported-hierarchy-1", "Hierarchy One")
	m2 := seedMachine(t, a.store, now, "reported-hierarchy-2", "Hierarchy Two")
	if err := a.store.SetMachineNotifyRule(ctx, MachineNotifyRule{MachineID: m1.ID, NotifyLevel: NotifyError, EmailTo: "machine@example.com", NtfyTopic: "machine-topic"}, now); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetJobRule(ctx, JobRule{MachineID: m1.ID, BackupID: "DB-1", BackupName: "Job One", NotifyMode: NotifyWarning, EmailTo: "job@example.com", NtfyTopic: "job-topic"}, now); err != nil {
		t.Fatal(err)
	}
	mustAlert := func(alert Alert) {
		t.Helper()
		if _, _, err := a.store.RaiseAlert(ctx, alert, now); err != nil {
			t.Fatal(err)
		}
	}
	mustAlert(Alert{Fingerprint: "h:job1", Kind: "backup_warning", Severity: "warning", MachineID: m1.ID, BackupID: "DB-1", Title: "job1"})
	mustAlert(Alert{Fingerprint: "h:job2", Kind: "backup_failed", Severity: "error", MachineID: m1.ID, BackupID: "DB-2", Title: "job2"})
	mustAlert(Alert{Fingerprint: "h:offline1", Kind: "machine_offline", Severity: "warning", MachineID: m1.ID, Title: "offline1"})
	mustAlert(Alert{Fingerprint: "h:m2", Kind: "machine_offline", Severity: "warning", MachineID: m2.ID, Title: "m2"})
	a.app.syncAlertNotifications(ctx, now)
	alerts, _ := a.store.ListAlerts(ctx, AlertFilter{})
	idByTitle := map[string]int64{}
	for _, al := range alerts {
		idByTitle[al.Title] = al.ID
	}
	deliveries, _ := a.store.ListDeliveries(ctx, 50)
	got := map[string]bool{}
	for _, d := range deliveries {
		got[fmt.Sprintf("%d:%s:%s", d.AlertID, d.Channel, d.Target)] = true
	}
	job1, job2 := idByTitle["job1"], idByTitle["job2"]
	m2id := idByTitle["m2"]
	if !got[fmt.Sprintf("%d:email:job@example.com", job1)] || !got[fmt.Sprintf("%d:ntfy:https://ntfy.test/job-topic", job1)] {
		t.Fatalf("job override deliveries missing: %#v", got)
	}
	if !got[fmt.Sprintf("%d:email:machine@example.com", job2)] || !got[fmt.Sprintf("%d:ntfy:https://ntfy.test/machine-topic", job2)] {
		t.Fatalf("machine override deliveries missing: %#v", got)
	}
	if !got[fmt.Sprintf("%d:email:ops@example.com", m2id)] || !got[fmt.Sprintf("%d:ntfy:https://ntfy.test/global-topic", m2id)] {
		t.Fatalf("global defaults should notify a warning alert: %#v", got)
	}
	if got[fmt.Sprintf("%d:email:machine@example.com", idByTitle["offline1"])] || got[fmt.Sprintf("%d:ntfy:https://ntfy.test/machine-topic", idByTitle["offline1"])] {
		t.Fatalf("machine error threshold should not notify warning offline alert: %#v", got)
	}
	if len(deliveries) != 6 {
		t.Fatalf("deliveries = %d, want 6: %#v", len(deliveries), deliveries)
	}
}

func TestReadAPIKeysAndHomepageEndpoints(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Now().UTC().Add(-2 * time.Hour)
	m := seedMachine(t, a.store, t0, "reported-api-key", "Widget NAS")
	body, _ := json.Marshal(completionPayload("reported-api-key", "Widget NAS", "DB-1", "Docs", "Success", t0))
	var mp map[string]any
	_ = json.Unmarshal(body, &mp)
	d := mp["Data"].(map[string]any)
	d["WarningsActualLength"], d["Warnings"] = 0, []string{}
	body, _ = json.Marshal(mp)
	run, _, err := a.store.IngestCompletion(ctx, m.ID, body, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	resp, page := a.postForm("/settings/api-keys", map[string][]string{"label": {"Homepage"}}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create API key = %d %.300s", resp.StatusCode, page)
	}
	rawKey := regexp.MustCompile(`dcr_[A-Za-z0-9_-]+`).FindString(string(page))
	if rawKey == "" {
		t.Fatalf("new API key not shown on settings page")
	}
	anon := &http.Client{Timeout: 5 * time.Second}
	get := func(path string) (int, []byte) {
		resp, err := anon.Get(a.url(path))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, _ := get("/api/summary"); code != http.StatusUnauthorized {
		t.Fatalf("summary without auth = %d", code)
	}
	if code, _ := get("/api/summary?api_key=dcr_wrong"); code != http.StatusUnauthorized {
		t.Fatalf("summary with bad key = %d", code)
	}
	code, summaryBody := get("/api/summary?api_key=" + rawKey)
	if code != http.StatusOK {
		t.Fatalf("summary with key = %d: %s", code, summaryBody)
	}
	var summary map[string]any
	if err := json.Unmarshal(summaryBody, &summary); err != nil {
		t.Fatal(err)
	}
	if summary["totalServers"].(float64) != 1 || summary["totalBackupSize"].(float64) != 4096 || summary["totalStorageUsed"].(float64) != 8192 {
		t.Fatalf("summary = %#v", summary)
	}
	req, _ := http.NewRequest(http.MethodGet, a.url("/api/lastbackup/Widget%20NAS"), nil)
	req.Header.Set("Authorization", "Bearer "+rawKey)
	resp2, err := anon.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	lastBody, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(lastBody), run.BackupName) || !strings.Contains(string(lastBody), `"status":"Success"`) {
		t.Fatalf("last backup = %d %s", resp2.StatusCode, lastBody)
	}
	keys, _ := a.store.ListAPIKeys(ctx)
	if len(keys) != 1 {
		t.Fatalf("keys = %#v", keys)
	}
	resp, _ = a.postForm("/settings/api-keys/"+strconv.FormatInt(keys[0].ID, 10)+"/revoke", map[string][]string{}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke = %d", resp.StatusCode)
	}
	if code, _ := get("/api/summary?api_key=" + rawKey); code != http.StatusUnauthorized {
		t.Fatalf("revoked key accepted: %d", code)
	}
}

func TestBuildMetricsStorageAndSuccessRate(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	runs := []Run{
		{MachineID: "m", BackupID: "a", Status: RunSuccess, StartedAt: now.Add(-48 * time.Hour), StorageBytes: 100, UploadedBytes: 10},
		{MachineID: "m", BackupID: "a", Status: RunWarning, StartedAt: now.Add(-24 * time.Hour), StorageBytes: 120, UploadedBytes: 20},
		{MachineID: "m", BackupID: "b", Status: RunFailed, StartedAt: now.Add(-1 * time.Hour), StorageBytes: 30, UploadedBytes: 5},
	}
	v := buildMetrics(runs, map[string]int64{"m\x00a": 90}, map[string]int64{"m\x00a": 4}, 7, now)
	if v.Total != 3 || v.Success != 1 || v.Warning != 1 || v.Failed != 1 || v.SuccessRate != 33 {
		t.Fatalf("success metrics = %+v", v)
	}
	if v.TotalStorage != 150 || v.TotalUploaded != 35 {
		t.Fatalf("storage metrics = %+v", v)
	}
	if len(v.StorageBars) != 7 || v.StorageBars[len(v.StorageBars)-1].Value != 150 {
		t.Fatalf("storage bars = %+v", v.StorageBars)
	}
	if v.OutcomeChart.Key != "outcomes" || len(v.Charts) < 8 {
		t.Fatalf("expected expanded charts, got outcome=%q charts=%d", v.OutcomeChart.Key, len(v.Charts))
	}
	found := map[string]bool{}
	kinds := map[string]bool{}
	for _, c := range v.Charts {
		found[c.Key] = true
		kinds[c.Kind] = true
	}
	for _, want := range []string{"runs", "success-rate", "storage", "uploaded", "duration", "average-duration", "source", "files", "versions"} {
		if !found[want] {
			t.Fatalf("missing chart %q", want)
		}
	}
	for _, kind := range []string{"bar", "line", "area"} {
		if !kinds[kind] {
			t.Fatalf("missing chart kind %q", kind)
		}
	}
	if len(v.OutcomeChart.Bars) == 0 || v.OutcomeChart.Bars[0].Class != "seg-success" {
		t.Fatalf("outcome chart should use semantic stacked bars: %#v", v.OutcomeChart.Bars)
	}
}

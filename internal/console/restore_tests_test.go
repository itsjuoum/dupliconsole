package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"dupliconsole/internal/wsproto"
)

func restoreTestReportBody(machineID, backupID, backupName, result string, begin, end time.Time) map[string]any {
	return map[string]any{
		"Data": map[string]any{
			"MainOperation": "RestoreTest", "ParsedResult": result,
			"BeginTime": begin.Format(time.RFC3339Nano), "EndTime": end.Format(time.RFC3339Nano),
			"Mode": "RandomFiles", "Version": 2, "Seed": 42,
			"FilesTested": 10, "FilesPassed": 9, "FilesFailed": 1, "FilesSkipped": 0,
			"BytesRestored": 1024, "BytesDownloaded": 2048, "RemoteVolumesDownloaded": 1,
			"DatabaseRecreated": false,
			"Failures": []map[string]any{{
				"Path": "/data/report.txt", "Reason": "ContentDiffers", "Expected": "a", "Actual": "b",
			}},
			"SourceDifferences": []any{},
			"Warnings":          []string{},
			"Errors":            []string{},
		},
		"Extra": map[string]any{
			"OperationName": "RestoreTest", "machine-id": machineID,
			"backup-id": backupID, "backup-name": backupName,
		},
		"LogLines":  []string{"[Info] Starting restore test"},
		"Exception": nil,
	}
}

func TestRestoreTestReportIngestionAndPolicies(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "rt-reported", "Restore Box")

	// One normal backup run gives the backup a first-seen time and a job.
	body, _ := json.Marshal(completionPayload("rt-reported", "Restore Box", "DB-1", "Documents", "Success", t0))
	var mp map[string]any
	_ = json.Unmarshal(body, &mp)
	d := mp["Data"].(map[string]any)
	d["WarningsActualLength"], d["Warnings"] = 0, []string{}
	body, _ = json.Marshal(mp)
	if _, _, err := a.store.IngestCompletion(ctx, m.ID, body, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	// A standalone restore test report is stored in restore_tests, not as a run.
	begin := t0.Add(2 * time.Hour)
	end := begin.Add(time.Minute)
	rtBody, _ := json.Marshal(restoreTestReportBody("rt-reported", "DB-1", "Documents", "Success", begin, end))
	run, changed, err := a.store.IngestCompletion(ctx, m.ID, rtBody, end.Add(time.Second))
	if err != nil || !changed || run.ID != "" {
		t.Fatalf("ingest restore test: run=%+v changed=%v err=%v", run, changed, err)
	}
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: m.ID, Limit: 10})
	if len(runs) != 1 {
		t.Fatalf("restore test created a backup run: %d runs", len(runs))
	}
	tests, err := a.store.ListRestoreTests(ctx, m.ID, "DB-1", 10)
	if err != nil || len(tests) != 1 {
		t.Fatalf("restore tests = %+v, err=%v", tests, err)
	}
	rt := tests[0]
	if rt.Status != RestoreTestPassed || rt.Result != "Success" || rt.FilesTested != 10 || rt.FilesPassed != 9 || rt.FilesFailed != 1 || rt.BytesRestored != 1024 || rt.Mode != "RandomFiles" {
		t.Fatalf("parsed restore test = %+v", rt)
	}
	if !strings.Contains(rt.FailuresJSON, "ContentDiffers") || rt.BackupName != "Documents" {
		t.Fatalf("stored failure detail = %q name=%q", rt.FailuresJSON, rt.BackupName)
	}
	// Duplicate delivery is idempotent.
	if _, changed, err := a.store.IngestCompletion(ctx, m.ID, rtBody, end.Add(2*time.Second)); err != nil || changed {
		t.Fatalf("duplicate restore test changed=%v err=%v", changed, err)
	}
	if all, _ := a.store.ListRestoreTests(ctx, m.ID, "DB-1", 10); len(all) != 1 {
		t.Fatalf("duplicate restore test stored: %d", len(all))
	}

	// Activity snapshots for RestoreTest are ignored instead of creating runs.
	act, _ := json.Marshal(map[string]any{
		"operation": "RestoreTest", "status": "Started", "startedUtc": begin.Format(time.RFC3339Nano),
		"reportedUtc": begin.Add(time.Second).Format(time.RFC3339Nano),
		"metadata":    map[string]any{"machineId": "rt-reported", "backupId": "DB-1", "backupName": "Documents"},
	})
	if _, changed, err := a.store.IngestActivity(ctx, m.ID, act, begin.Add(time.Second)); err != nil || changed {
		t.Fatalf("restore test activity changed=%v err=%v", changed, err)
	}
	if runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: m.ID, Limit: 10}); len(runs) != 1 {
		t.Fatalf("restore test activity created a run: %d", len(runs))
	}

	// Create a policy through the Alert Center form.
	resp, page := a.postForm("/restore-policies", map[string][]string{
		"name": {"Weekly docs"}, "enabled": {"1"}, "alert_overdue": {"1"}, "run_on_connect": {"1"}, "send_frequency": {"1"},
		"interval_value": {"7"}, "interval_unit": {"days"},
		"machine_pattern": {"Restore-*"}, "backup_pattern": {"Doc*"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Restore test policy saved") || !strings.Contains(string(page), "Weekly docs") {
		t.Fatalf("create policy failed: %d %.300s", resp.StatusCode, page)
	}
	policies, _ := a.store.ListRestoreTestPolicies(ctx)
	if len(policies) != 1 || policies[0].IntervalMinutes != 10080 || policies[0].FrequencyMinutes != 0 || !policies[0].Enabled {
		t.Fatalf("created policy = %+v", policies)
	}
	if policies[0].EffectiveFrequencyMinutes() != 3360 {
		t.Fatalf("effective frequency = %d", policies[0].EffectiveFrequencyMinutes())
	}

	// Status uses the last passing test as its base and reports not-overdue.
	now := end.Add(24 * time.Hour)
	st, err := a.store.RestoreTestStatus(ctx, m, "DB-1", "Documents", now)
	if err != nil || st.Policy == nil || st.Overdue || st.DueAt == nil || !st.DueAt.Equal(end.Add(7*24*time.Hour)) {
		t.Fatalf("status after passing test = %+v, err=%v", st, err)
	}

	// After the due date the hourly-style check raises one overdue alert.
	late := end.Add(8 * 24 * time.Hour)
	srv := &Server{store: a.store, log: testLogger(), hub: a.app.hub}
	srv.checkRestoreTestPolicies(ctx, late)
	alerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "restore_test_overdue"})
	if len(alerts) != 1 || alerts[0].Severity != "error" || alerts[0].BackupID != "DB-1" {
		t.Fatalf("overdue alerts = %+v", alerts)
	}
	srv.checkRestoreTestPolicies(ctx, late.Add(time.Hour))
	alerts, _ = a.store.ListAlerts(ctx, AlertFilter{Kind: "restore_test_overdue"})
	if len(alerts) != 1 {
		t.Fatalf("overdue alert duplicated: %+v", alerts)
	}

	// A failed restore test raises a failure alert and does not move the due date.
	failBegin := late.Add(2 * time.Hour)
	failEnd := failBegin.Add(time.Minute)
	failBody, _ := json.Marshal(restoreTestReportBody("rt-reported", "DB-1", "Documents", "Error", failBegin, failEnd))
	if _, changed, err := a.store.IngestCompletion(ctx, m.ID, failBody, failEnd.Add(time.Second)); err != nil || !changed {
		t.Fatalf("ingest failed test: changed=%v err=%v", changed, err)
	}
	failedTests, _ := a.store.ListRestoreTests(ctx, m.ID, "DB-1", 10)
	if failedTests[0].Status != RestoreTestFailed {
		t.Fatalf("latest test = %+v", failedTests[0])
	}
	failedAlerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "restore_test_failed"})
	if len(failedAlerts) != 1 {
		t.Fatalf("failed alerts = %+v", failedAlerts)
	}
	st, _ = a.store.RestoreTestStatus(ctx, m, "DB-1", "Documents", failEnd.Add(time.Minute))
	if st.LastPassAt == nil || !st.LastPassAt.Equal(end) || !st.Overdue {
		t.Fatalf("failed test moved the due date or cleared overdue: %+v", st)
	}

	// A warning counts as passing, moves the due date and clears the overdue and
	// failed alerts, while remaining visible as a warning alert.
	warnBegin := late.Add(3 * time.Hour)
	warnEnd := warnBegin.Add(time.Minute)
	warnBody, _ := json.Marshal(restoreTestReportBody("rt-reported", "DB-1", "Documents", "Warning", warnBegin, warnEnd))
	if _, changed, err := a.store.IngestCompletion(ctx, m.ID, warnBody, warnEnd.Add(time.Second)); err != nil || !changed {
		t.Fatalf("ingest warning test: changed=%v err=%v", changed, err)
	}
	if overdue, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "restore_test_overdue"}); len(overdue) != 0 {
		t.Fatalf("overdue alert not resolved by passing test: %+v", overdue)
	}
	if failed, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "restore_test_failed"}); len(failed) != 0 {
		t.Fatalf("failure alert not resolved: %+v", failed)
	}
	warnAlerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "restore_test_warning"})
	if len(warnAlerts) != 1 {
		t.Fatalf("warning alerts = %+v", warnAlerts)
	}
	st, _ = a.store.RestoreTestStatus(ctx, m, "DB-1", "Documents", warnEnd.Add(time.Minute))
	if st.Overdue || st.DueAt == nil || !st.DueAt.Equal(warnEnd.Add(7*24*time.Hour)) {
		t.Fatalf("warning did not move due date: %+v", st)
	}

	// A subsequent clean pass resolves the warning alert.
	passBegin := warnEnd.Add(time.Hour)
	passEnd := passBegin.Add(time.Minute)
	passBody, _ := json.Marshal(restoreTestReportBody("rt-reported", "DB-1", "Documents", "Success", passBegin, passEnd))
	if _, changed, err := a.store.IngestCompletion(ctx, m.ID, passBody, passEnd.Add(time.Second)); err != nil || !changed {
		t.Fatalf("ingest passing test: %v", err)
	}
	if active, _ := a.store.ListAlerts(ctx, AlertFilter{}); len(active) != 0 {
		t.Fatalf("active alerts after clean pass = %+v", active)
	}
	if all, _ := a.store.ListRestoreTests(ctx, m.ID, "DB-1", 10); len(all) != 4 {
		t.Fatalf("restore test history = %d, want 4", len(all))
	}

	// The test report page renders the details and failures.
	resp, page = a.get("/restore-tests/" + rt.ID)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Restore test") || !strings.Contains(string(page), "ContentDiffers") {
		t.Fatalf("restore report page = %d %.300s", resp.StatusCode, page)
	}

	// The alert center page lists policies and the form; machine page shows the
	// restore test column state.
	resp, page = a.get("/alerts")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Restore test policies") || !strings.Contains(string(page), "Weekly docs") {
		t.Fatalf("alerts page policies = %d", resp.StatusCode)
	}
	resp, page = a.get("/machines/" + m.ID)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "restore-tests") || !strings.Contains(string(page), "Run restore test") {
		t.Fatalf("machine restore tests panel = %d", resp.StatusCode)
	}
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Restore test") || !strings.Contains(string(page), "overdue") {
		t.Fatalf("machine list restore column = %d", resp.StatusCode)
	}
}

func TestRestoreTestPolicyPriorityFiltersAndValidity(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, now, "rt-policy", "Office-NAS")
	other := seedMachine(t, a.store, now, "rt-other", "Laptop")
	third := seedMachine(t, a.store, now, "rt-third", "Third")

	// Unfiltered policy first, then a matching filtered policy; the filtered
	// policy wins even though it is newer.
	basePolicy, err := a.store.CreateRestoreTestPolicy(ctx, RestoreTestPolicy{Name: "All", Enabled: true, IntervalMinutes: 7 * 1440, AlertOverdue: true, SendFrequency: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := a.store.CreateRestoreTestPolicy(ctx, RestoreTestPolicy{
		Name: "Office docs", Enabled: true, IntervalMinutes: 24 * 60, FrequencyMinutes: 8 * 60,
		AlertOverdue: true, SendFrequency: true,
		BackupPattern: "Doc*", MachinePattern: "Office-*",
	}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	policies, _ := a.store.ListRestoreTestPolicies(ctx)
	got := matchRestorePolicy(policies, m, "DB-1", "Documents")
	if got == nil || got.ID != filtered.ID {
		t.Fatalf("matched policy = %+v, want filtered %d", got, filtered.ID)
	}
	// Any matching filter selects the backup: the machine pattern covers every
	// backup on Office machines, and the backup pattern covers Documents on
	// every machine.
	got = matchRestorePolicy(policies, m, "DB-2", "Photos")
	if got == nil || got.ID != filtered.ID {
		t.Fatalf("machine pattern match on another backup = %+v, want filtered %d", got, filtered.ID)
	}
	got = matchRestorePolicy(policies, other, "DB-1", "Documents")
	if got == nil || got.ID != filtered.ID {
		t.Fatalf("backup pattern match on another machine = %+v, want filtered %d", got, filtered.ID)
	}
	got = matchRestorePolicy(policies, other, "DB-2", "Photos")
	if got == nil || got.ID != basePolicy.ID {
		t.Fatalf("unmatched filtered policy fallback = %+v, want base %d", got, basePolicy.ID)
	}

	// Filtering by machine ID and backup ref selects the filtered policy too.
	filtered2, err := a.store.CreateRestoreTestPolicy(ctx, RestoreTestPolicy{
		Name: "Selected", Enabled: true, IntervalMinutes: 2 * 1440, SendFrequency: false,
		Machines: []string{other.ID}, Backups: []RestoreTestBackupRef{{MachineID: third.ID, BackupID: "DB-9"}},
	}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	policies, _ = a.store.ListRestoreTestPolicies(ctx)
	if got := matchRestorePolicy(policies, other, "DB-x", "Anything"); got == nil || got.ID != filtered2.ID {
		t.Fatalf("machine ID filter match = %+v", got)
	}
	if got := matchRestorePolicy(policies, third, "DB-9", "Anything"); got == nil || got.ID != filtered2.ID {
		t.Fatalf("backup ref filter match = %+v", got)
	}

	// Glob semantics: whole name, case-sensitive, * and ?.
	cases := []struct {
		pat, val string
		want     bool
	}{
		{"Office-*", "Office-NAS", true},
		{"office-*", "Office-NAS", false},
		{"*NAS", "Office-NAS", true},
		{"DB-?", "DB-1", true},
		{"DB-?", "DB-12", false},
		{"*", "Anything", true},
	}
	for _, tc := range cases {
		if got := globMatch(tc.pat, tc.val); got != tc.want {
			t.Errorf("globMatch(%q,%q)=%v want %v", tc.pat, tc.val, got, tc.want)
		}
	}

	// Invalid policies are rejected by the form: short interval, frequency not
	// shorter than interval, missing name.
	for _, form := range []map[string][]string{
		{"name": {"Bad interval"}, "interval_value": {"30"}, "interval_unit": {"minutes"}},
		{"name": {"Bad frequency"}, "interval_value": {"1"}, "interval_unit": {"days"}, "frequency_value": {"1"}, "frequency_unit": {"days"}},
		{"name": {""}, "interval_value": {"7"}, "interval_unit": {"days"}},
	} {
		resp, page := a.postForm("/restore-policies", form, true)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Check the policy name") {
			t.Fatalf("invalid policy accepted: %d %.200s", resp.StatusCode, page)
		}
	}
	if count, _ := a.store.ListRestoreTestPolicies(ctx); len(count) != 3 {
		t.Fatalf("invalid policy persisted: %d policies", len(count))
	}

	// Update via form and delete via form.
	resp, page := a.postForm("/restore-policies/"+itoa(basePolicy.ID), map[string][]string{
		"name": {"All updated"}, "enabled": {"1"}, "alert_overdue": {"1"}, "send_frequency": {"1"},
		"interval_value": {"2"}, "interval_unit": {"weeks"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "All updated") {
		t.Fatalf("update policy failed: %d %.200s", resp.StatusCode, page)
	}
	updated, _ := a.store.GetRestoreTestPolicy(ctx, basePolicy.ID)
	if updated.IntervalMinutes != 2*10080 {
		t.Fatalf("updated interval = %d", updated.IntervalMinutes)
	}
	resp, page = a.postForm("/restore-policies/"+itoa(filtered2.ID)+"/delete", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Restore test policy deleted") {
		t.Fatalf("delete policy failed: %d %.200s", resp.StatusCode, page)
	}
	if _, err := a.store.GetRestoreTestPolicy(ctx, filtered2.ID); err == nil {
		t.Fatal("deleted policy still exists")
	}
}

func TestRestoreTestIntervalsAndControlCommand(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)

	// Enroll a machine through a link and connect it over WebSocket so we can
	// inspect updatesettings and answer restore test control messages.
	resp, body := a.postForm("/links", map[string][]string{
		"label": {"restore link"}, "expiry_hours": {"24"}, "max_uses": {"0"}, "requires_approval": {"0"},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create link: %d", resp.StatusCode)
	}
	m := linkTokenPattern.FindSubmatch(body)
	if m == nil {
		t.Fatal("link token missing")
	}
	resp, claim := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+string(m[1]), registerBody("restore-ws", "Restore WS"))
	if resp.StatusCode != http.StatusOK || claim.JWT == "" {
		t.Fatalf("register: %d %+v", resp.StatusCode, claim)
	}
	machine, err := a.store.FindMachineByReportedID(ctx, "restore-ws")
	if err != nil {
		t.Fatal(err)
	}
	// Give the machine one reported backup job.
	payload, _ := json.Marshal(completionPayload("restore-ws", "Restore WS", "DB-7", "Docs", "Success", t0))
	var mp map[string]any
	_ = json.Unmarshal(payload, &mp)
	mp["Data"].(map[string]any)["WarningsActualLength"], mp["Data"].(map[string]any)["Warnings"] = 0, []string{}
	payload, _ = json.Marshal(mp)
	if _, _, err := a.store.IngestCompletion(ctx, machine.ID, payload, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// An unfiltered policy sends its frequency as the default and for the job.
	if _, err := a.store.CreateRestoreTestPolicy(ctx, RestoreTestPolicy{
		Name: "Default send", Enabled: true, IntervalMinutes: 7 * 1440, FrequencyMinutes: 48 * 60, SendFrequency: true,
	}, t0); err != nil {
		t.Fatal(err)
	}
	intervals, err := RestoreTestIntervalsForMachine(ctx, a.store, machine)
	if err != nil || !strings.Contains(intervals, `"DB-7":"172800s"`) || !strings.Contains(intervals, `"":"172800s"`) {
		t.Fatalf("intervals = %q err=%v", intervals, err)
	}

	ws, controlID, control := a.connectAgent(t, claim)
	if got := control.Parameters[wsproto.ParamRestoreTestIntervals]; got != intervals {
		t.Fatalf("updatesettings restoretestintervals = %q, want %q", got, intervals)
	}
	if control.Parameters["reportoperations"] != "Backup,RestoreTest" {
		t.Fatalf("reportoperations = %q", control.Parameters["reportoperations"])
	}
	ws.ackSettings(controlID, control, true, "")

	// RunRestoreTest sends the restore test control command and reads the
	// accepted backup ids from the agent response.
	resultCh := make(chan []string, 1)
	errCh := make(chan error, 1)
	go func() {
		ids, err := a.app.hub.RunRestoreTest(ctx, machine.ID, []string{"DB-7"})
		if err != nil {
			errCh <- err
			return
		}
		resultCh <- ids
	}()
	env := ws.mustRead()
	if env.Type != wsproto.TypeControl {
		t.Fatalf("expected control command, got %+v", env)
	}
	var req wsproto.ControlRequest
	if err := env.PayloadJSON(&req); err != nil || req.Command != wsproto.CommandRestoreTest || req.Parameters[wsproto.ParamBackupIDs] != "DB-7" {
		t.Fatalf("restore test control = %+v err=%v", req, err)
	}
	reply, _ := wsproto.NewEnvelope(ws.id, "server", wsproto.TypeControl, env.MessageID, wsproto.ControlResponse{
		Success: true, Output: map[string]string{wsproto.OutputQueuedBackupIDs: "DB-7"},
	})
	ws.send(reply)
	select {
	case ids := <-resultCh:
		if len(ids) != 1 || ids[0] != "DB-7" {
			t.Fatalf("queued ids = %v", ids)
		}
	case err := <-errCh:
		t.Fatalf("RunRestoreTest: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("RunRestoreTest did not return")
	}

	// Offline machines report ErrMachineOffline for manual restore tests.
	if _, err := a.app.hub.RunRestoreTest(ctx, "missing-machine", []string{"DB-7"}); err == nil {
		t.Fatal("offline restore test did not fail")
	}

	// Nested RestoreTestResults in a backup completion report are recorded too.
	nestedBegin := t0.Add(5 * time.Minute)
	nestedEnd := nestedBegin.Add(time.Minute)
	nested := restoreTestReportBody("restore-ws", "DB-8", "Nested", "Success", nestedBegin, nestedEnd)["Data"]
	nestedRun := completionPayload("restore-ws", "Restore WS", "DB-8", "Nested", "Success", nestedBegin)
	nestedRun["Data"].(map[string]any)["WarningsActualLength"], nestedRun["Data"].(map[string]any)["Warnings"] = 0, []string{}
	nestedRun["Data"].(map[string]any)["RestoreTestResults"] = nested
	nestedBody, _ := json.Marshal(nestedRun)
	if _, _, err := a.store.IngestCompletion(ctx, machine.ID, nestedBody, nestedEnd.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	nestedTests, _ := a.store.ListRestoreTests(ctx, machine.ID, "DB-8", 10)
	if len(nestedTests) != 1 || nestedTests[0].Status != RestoreTestPassed || nestedTests[0].FilesPassed != 9 {
		t.Fatalf("nested restore tests = %+v", nestedTests)
	}
}

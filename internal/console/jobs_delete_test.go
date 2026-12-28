package console

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDeleteRunAndJobHistoryUI(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "delete-machine", "Delete Box")
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0)
	ingestCaseRun(t, a, m, "DB-2", "Photos", "Success", t0.Add(time.Hour))
	if err := a.store.SetJobRule(ctx, JobRule{MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", NotifyMode: NotifyError}, t0); err != nil {
		t.Fatal(err)
	}
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: m.ID, Limit: 10})
	if len(runs) != 2 {
		t.Fatalf("runs = %d", len(runs))
	}
	var first Run
	for _, r := range runs {
		if r.BackupID == "DB-1" {
			first = r
		}
	}
	resp, page := a.postForm("/jobs/"+first.ID+"/delete", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Run history entry deleted") {
		t.Fatalf("delete run: %d %.200s", resp.StatusCode, page)
	}
	if _, err := a.store.GetRun(ctx, first.ID); err == nil {
		t.Fatal("deleted run still exists")
	}
	if runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: m.ID, Limit: 10}); len(runs) != 1 {
		t.Fatalf("runs after delete = %d", len(runs))
	}

	// Machine page lists backup jobs with a delete-history action.
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0.Add(2*time.Hour))
	resp, page = a.get("/machines/" + m.ID)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Delete job history") || !strings.Contains(string(page), "backup-jobs") {
		t.Fatalf("machine job delete UI missing: %d", resp.StatusCode)
	}
	resp, page = a.postForm("/machines/"+m.ID+"/jobs/delete", map[string][]string{"backup_id": {"DB-1"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Backup job console history deleted") {
		t.Fatalf("delete job history: %d %.200s", resp.StatusCode, page)
	}
	if runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: m.ID, BackupID: "DB-1", Limit: 10}); len(runs) != 0 {
		t.Fatalf("job runs remain: %d", len(runs))
	}
	if rule, _ := a.store.GetJobRule(ctx, m.ID, "DB-1"); rule.ScheduleMinutes != 0 || rule.NotifyMode != "" {
		t.Fatalf("job rule not removed: %+v", rule)
	}
	if alerts, _ := a.store.ListAlerts(ctx, AlertFilter{MachineID: m.ID, IncludeResolved: true}); len(alerts) != 0 {
		t.Fatalf("job alerts not removed: %+v", alerts)
	}
	if jobs, _ := a.store.ListJobs(ctx, m.ID); len(jobs) != 1 || jobs[0].BackupID != "DB-2" {
		t.Fatalf("remaining jobs = %+v", jobs)
	}
	// The machine itself remains.
	if _, err := a.store.GetMachine(ctx, m.ID); err != nil {
		t.Fatalf("machine removed with job history: %v", err)
	}
}

func TestCollectLogsWithoutSavingConnector(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/auth/login" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"AccessToken":"collect-token"}`))
		case r.Method == http.MethodGet && r.Header.Get("Authorization") != "Bearer collect-token":
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case r.URL.Path == "/api/v1/systeminfo":
			_, _ = w.Write([]byte(`{"MachineName":"CollectOnly","MachineID":"collect-only-id"}`))
		case r.URL.Path == "/api/v1/backups":
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	resp, page := a.postForm("/settings/collect", map[string][]string{
		"url": {fake.URL}, "password": {"secret-pass"}, "allow_http": {"1"}, "collect_only": {"1"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "CollectOnly") {
		t.Fatalf("collect-only failed: %d %.300s", resp.StatusCode, page)
	}
	m, err := a.store.FindMachineByReportedID(ctx, "collect-only-id")
	if err != nil {
		t.Fatalf("collect-only machine missing: %v", err)
	}
	if conn, err := a.store.GetConnector(ctx, m.ID); err == nil {
		t.Fatalf("collect-only saved connector: %+v", conn)
	}
	resp, page = a.get("/settings")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "collect-only-id</a>") {
		t.Fatalf("collect-only connector appeared in settings list")
	}
	resp, page = a.postForm("/settings/collect", map[string][]string{
		"bulk_hosts": {fake.URL + "\n" + fake.URL}, "password": {"secret-pass"}, "allow_http": {"1"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Bulk direct import finished") {
		t.Fatalf("bulk collect failed: %d %.300s", resp.StatusCode, page)
	}
	events, _ := a.store.ListEvents(ctx, EventFilter{Category: "backup", Limit: 20})
	found := false
	for _, e := range events {
		if strings.Contains(e.Message, "Bulk direct import checked 1 host(s): 1 succeeded, 0 failed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("bulk collect summary event missing: %+v", events)
	}
}

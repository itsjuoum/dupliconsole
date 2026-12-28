package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestExportEndpointsAndScoping(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ma := seedMachine(t, a.store, t0, "exp-a", "Export A")
	mb := seedMachine(t, a.store, t0, "exp-b", "Export B")
	ingestCaseRun(t, a, ma, "DB-1", "Alpha Docs", "Success", t0)
	ingestCaseRun(t, a, mb, "DB-2", "Beta Photos", "Fatal", t0)
	if err := a.store.AddEvent(ctx, "info", "job", ma.ID, "Alpha event searched text", t0); err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddEvent(ctx, "warning", "job", mb.ID, "Beta secret event", t0); err != nil {
		t.Fatal(err)
	}

	// Admin exports jobs as CSV and JSON.
	resp, body := a.get("/export/jobs.csv")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/csv") || !strings.Contains(string(body), "Alpha Docs") || !strings.Contains(string(body), "Beta Photos") {
		t.Fatalf("admin jobs csv = %d %.200s", resp.StatusCode, body)
	}
	resp, body = a.get("/export/jobs.json")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin jobs json = %d", resp.StatusCode)
	}
	var jobsExport struct {
		Count int              `json:"count"`
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &jobsExport); err != nil || jobsExport.Count != 2 || len(jobsExport.Items) != 2 {
		t.Fatalf("jobs json = %+v err=%v", jobsExport, err)
	}
	// Export links appear on the pages.
	resp, page := a.get("/machines")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "/export/machines.csv") {
		t.Fatalf("machines export link missing")
	}
	resp, page = a.get("/events?q=searched")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alpha event searched text") || strings.Contains(string(page), "Beta secret event") {
		t.Fatalf("event search page = %d", resp.StatusCode)
	}
	resp, body = a.get("/export/events.csv?q=searched")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Alpha event searched text") || strings.Contains(string(body), "Beta secret event") {
		t.Fatalf("event search export = %d %.200s", resp.StatusCode, body)
	}

	// A run report contains the operation log.
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: ma.ID, Limit: 1})
	if len(runs) != 1 {
		t.Fatal("run not found")
	}
	resp, body = a.get("/export/runs/" + runs[0].ID + ".json")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Alpha Docs") || !strings.Contains(string(body), "logs") {
		t.Fatalf("run json export = %d %.200s", resp.StatusCode, body)
	}
	// The job detail page now has charts scoped to this backup job.
	resp, page = a.get("/jobs/" + runs[0].ID + "?range=7")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Backup operations") || !strings.Contains(string(page), "Success rate · 7 days") {
		t.Fatalf("job page charts = %d", resp.StatusCode)
	}
	// The dashboard shows fleet totals from real data.
	resp, page = a.get("/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Backup jobs") || !strings.Contains(string(page), "Latest source data") || !strings.Contains(string(page), "Overdue backups / restore tests") {
		t.Fatalf("dashboard totals = %d", resp.StatusCode)
	}
	// Machines and jobs support table/cards layout toggle.
	resp, page = a.get("/machines?view=cards")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "machine-card-grid") || !strings.Contains(string(page), "Export A") {
		t.Fatalf("machine cards view = %d", resp.StatusCode)
	}
	resp, page = a.get("/jobs?view=cards")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "run-cards") || !strings.Contains(string(page), "Alpha Docs") {
		t.Fatalf("job cards view = %d", resp.StatusCode)
	}

	// A read-only user restricted to machine A sees only A in every export.
	hash, err := hashPassword("reader-password")
	if err != nil {
		t.Fatal(err)
	}
	user, err := a.store.CreateUser(ctx, "reader", hash, RoleUser, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetUserGrants(ctx, user.ID, nil, []string{ma.ID}); err != nil {
		t.Fatal(err)
	}
	client := newBrowserClient(t)
	loginTestClient(t, a, client, "reader", "reader-password")
	resp, body = clientGet(t, client, a.url("/export/jobs.csv"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Alpha Docs") || strings.Contains(string(body), "Beta Photos") {
		t.Fatalf("restricted jobs export leaked: %d %.200s", resp.StatusCode, body)
	}
	resp, body = clientGet(t, client, a.url("/export/machines.json"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Export A") || strings.Contains(string(body), "Export B") {
		t.Fatalf("restricted machines export leaked: %d %.200s", resp.StatusCode, body)
	}
	resp, body = clientGet(t, client, a.url("/export/events.csv"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "Beta secret event") || !strings.Contains(string(body), "Alpha event searched text") {
		t.Fatalf("restricted events export leaked: %d %.200s", resp.StatusCode, body)
	}
	otherRuns, _ := a.store.ListRuns(ctx, RunFilter{MachineID: mb.ID, Limit: 1})
	resp, _ = clientGet(t, client, a.url("/export/runs/"+otherRuns[0].ID+".json"))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("restricted run export status = %d, want 404", resp.StatusCode)
	}
	// Unauthenticated export redirects to login and leaks no data.
	anon := newBrowserClient(t)
	resp, body = clientGet(t, anon, a.url("/export/jobs.csv"))
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/login" || strings.Contains(string(body), "Alpha Docs") {
		t.Fatalf("anonymous export = %d path=%s", resp.StatusCode, resp.Request.URL.Path)
	}
}

package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestServerPersistedColumnsAndDashboardOrder(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	seedMachine(t, a.store, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC), "layout-machine", "Layout NAS")

	resp, page := a.postForm("/preferences", map[string][]string{
		"theme": {"system"}, "density": {"comfortable"}, "language": {"en"}, "landing": {"dashboard"}, "table_rows": {"200"},
		"columns_present":    {"1"},
		"machine_columns":    {"status"},
		"job_columns":        {"status", "backup", "machine"},
		"dash_order_present": {"1"},
		"dash_order_summary": {"6"},
		"dash_order_totals":  {"5"},
		"dash_order_chart":   {"4"},
		"dash_order_live":    {"3"},
		"dash_order_fleet":   {"2"},
		"dash_order_recent":  {"1"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Display preferences saved") {
		t.Fatalf("save layout prefs = %d %.300s", resp.StatusCode, page)
	}
	prefs, _ := a.store.GetUserPreferences(ctx, 1)
	wantMachineHidden := "tags,last-online,last-backup,restore,source,destination,version"
	wantJobHidden := "started,duration,storage,uploaded,warnings,result"
	if prefs.MachineHiddenColumns != wantMachineHidden || prefs.JobHiddenColumns != wantJobHidden {
		t.Fatalf("saved hidden columns = machine %q jobs %q", prefs.MachineHiddenColumns, prefs.JobHiddenColumns)
	}
	if prefs.DashboardOrder != "recent,fleet,live,chart,totals,summary" {
		t.Fatalf("dashboard order = %q", prefs.DashboardOrder)
	}

	// The machines table and column menu reflect server preferences.
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("machines page = %d", resp.StatusCode)
	}
	if !strings.Contains(string(page), "machine-table hide-col-tags") || !strings.Contains(string(page), "hide-col-last-online") || !strings.Contains(string(page), "hide-col-source") || strings.Contains(string(page), "hide-col-status") {
		t.Fatalf("machine table hidden classes missing")
	}
	if strings.Contains(string(page), `data-col-toggle="tags" checked`) || strings.Contains(string(page), `data-col-toggle="source" checked`) || !strings.Contains(string(page), `data-col-toggle="status" checked`) {
		t.Fatalf("machine column chooser hidden columns state incorrect")
	}

	// The jobs table uses the same wrapper for hidden column classes.
	resp, page = a.get("/jobs")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "run-table") || !strings.Contains(string(page), "hide-col-duration") || strings.Contains(string(page), "hide-col-status") {
		t.Fatalf("jobs table hidden classes = %d", resp.StatusCode)
	}

	// Dashboard sections render in the saved order.
	resp, page = a.get("/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard page = %d", resp.StatusCode)
	}
	recentAt := strings.Index(string(page), "Recent backup runs")
	summaryAt := strings.Index(string(page), `aria-label="Fleet summary"`)
	if recentAt < 0 || summaryAt < 0 || recentAt > summaryAt {
		t.Fatalf("dashboard order positions recent=%d summary=%d", recentAt, summaryAt)
	}

	// The inline machine column chooser endpoint updates only the hidden list.
	resp, body := a.postForm("/preferences/columns", map[string][]string{
		"table": {"machines"}, "hidden_columns": {"source,version"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("columns endpoint = %d %s", resp.StatusCode, body)
	}
	prefs, _ = a.store.GetUserPreferences(ctx, 1)
	if prefs.MachineHiddenColumns != "source,version" || prefs.JobHiddenColumns != wantJobHidden || prefs.DashboardOrder != "recent,fleet,live,chart,totals,summary" {
		t.Fatalf("columns endpoint changed other prefs: %+v", prefs)
	}
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "hide-col-source") || !strings.Contains(string(page), "hide-col-version") || strings.Contains(string(page), "hide-col-last-online") {
		t.Fatalf("updated machine hidden classes = %d", resp.StatusCode)
	}
	// Invalid table is rejected.
	resp, _ = a.postForm("/preferences/columns", map[string][]string{"table": {"unknown"}, "hidden_columns": {"source"}}, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid columns table = %d", resp.StatusCode)
	}
}

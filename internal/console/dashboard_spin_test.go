package console

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestDashboardRunningJobsIconSpinsOnlyWhileRunning(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	resp, page := a.get("/")
	if resp.StatusCode != 200 || strings.Contains(string(page), "stat-icon-spin") {
		t.Fatalf("dashboard with no running jobs should not spin: %d", resp.StatusCode)
	}
	m := seedMachine(t, a.store, now, "spin-machine", "Spin Box")
	run := Run{
		ID: newRandomID(8), MachineID: m.ID, BackupID: "DB-SPIN", BackupName: "Spin backup",
		Operation: "Backup", StartedAt: now, Status: RunRunning, CreatedAt: now, UpdatedAt: now,
	}
	if err := a.store.InsertRun(ctx, &run); err != nil {
		t.Fatal(err)
	}
	resp, page = a.get("/")
	if resp.StatusCode != 200 || !strings.Contains(string(page), `stat-icon stat-icon-info stat-icon-spin`) {
		t.Fatalf("dashboard with a running job should spin: %d", resp.StatusCode)
	}
	// The animation must survive the global reduced-motion rule.
	css, err := webFS.ReadFile("web/static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(css, []byte(".stat-icon-spin { animation: stat-icon-spin 1.2s linear infinite !important")) ||
		!bytes.Contains(css, []byte(".stat-icon-spin { animation-duration: 2.4s !important; animation-iteration-count: infinite !important; }")) {
		t.Fatal("spinning activity icon CSS is missing or can be disabled by reduced-motion rules")
	}
}

package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPerBackupAccessGrants(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m1 := seedMachine(t, a.store, t0, "backup-acl-one", "Machine One")
	m2 := seedMachine(t, a.store, t0, "backup-acl-two", "Machine Two")
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	ingestCaseRun(t, a, m1, "DB-1", "Allowed Docs", "Success", t0.Add(time.Hour))
	ingestCaseRun(t, a, m1, "DB-2", "Secret Photos", "Fatal", t0.Add(2*time.Hour))
	ingestCaseRun(t, a, m2, "DB-3", "Other Docs", "Success", t0.Add(3*time.Hour))
	if err := a.store.AddEvent(ctx, "info", "job", m1.ID, "machine-one-secret-log", t0.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddEvent(ctx, "info", "job", m2.ID, "machine-two-secret-log", t0.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	allowedKey := m1.ID + "|DB-1"
	resp, page := a.postForm("/users", map[string][]string{
		"username": {"backupreader"}, "password": {"reader-password"}, "role": {"user"},
		"backups": {allowedKey},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "User created") {
		t.Fatalf("create user with backup grant = %d %.300s", resp.StatusCode, page)
	}
	user, err := a.store.GetUserByUsername(ctx, "backupreader")
	if err != nil {
		t.Fatal(err)
	}
	grants, _ := a.store.ListUserBackupGrants(ctx, user.ID)
	if len(grants) != 1 || grants[0].MachineID != m1.ID || grants[0].BackupID != "DB-1" {
		t.Fatalf("stored backup grants = %+v", grants)
	}
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: m1.ID, Limit: 20})
	var allowedRun, secretRun Run
	for _, r := range runs {
		switch r.BackupID {
		case "DB-1":
			allowedRun = r
		case "DB-2":
			secretRun = r
		}
	}
	if allowedRun.ID == "" || secretRun.ID == "" {
		t.Fatalf("runs missing: %+v", runs)
	}

	client := newBrowserClient(t)
	loginTestClient(t, a, client, "backupreader", "reader-password")
	resp, body := clientGet(t, client, a.url("/machines"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Machine One") || strings.Contains(string(body), "Machine Two") {
		t.Fatalf("backup-scoped machines list = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/jobs"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Allowed Docs") || strings.Contains(string(body), "Secret Photos") || strings.Contains(string(body), "Other Docs") {
		t.Fatalf("backup-scoped jobs = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/machines/"+m1.ID))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Allowed Docs") || strings.Contains(string(body), "Secret Photos") {
		t.Fatalf("backup-scoped machine detail = %d", resp.StatusCode)
	}
	resp, _ = clientGet(t, client, a.url("/jobs/"+allowedRun.ID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed job detail = %d", resp.StatusCode)
	}
	resp, _ = clientGet(t, client, a.url("/jobs/"+secretRun.ID))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("secret job detail = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/alerts?resolved=1"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "Secret Photos") {
		t.Fatalf("backup-scoped alerts leaked secret = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/cases?status=all"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "Secret Photos") {
		t.Fatalf("backup-scoped cases leaked secret = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/events"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "machine-one-secret-log") || strings.Contains(string(body), "machine-two-secret-log") {
		t.Fatalf("backup-scoped events leaked machine logs = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/export/jobs.json"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Allowed Docs") || strings.Contains(string(body), "Secret Photos") || strings.Contains(string(body), "Other Docs") {
		t.Fatalf("backup-scoped jobs export = %d", resp.StatusCode)
	}
	resp, _ = clientGet(t, client, a.url("/export/runs/"+secretRun.ID+".json"))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("secret run export = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/export/runs/"+allowedRun.ID+".json"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Allowed Docs") {
		t.Fatalf("allowed run export = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/api/v1/jobs"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Allowed Docs") || strings.Contains(string(body), "Secret Photos") {
		t.Fatalf("backup-scoped API jobs = %d %s", resp.StatusCode, body)
	}
	resp, body = clientGet(t, client, a.url("/api/v1/alerts"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "Secret Photos") {
		t.Fatalf("backup-scoped API alerts leaked = %d %s", resp.StatusCode, body)
	}
	resp, body = clientGet(t, client, a.url("/api/v1/events"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "machine-one-secret-log") || strings.Contains(string(body), "machine-two-secret-log") {
		t.Fatalf("backup-scoped API events leaked = %d %s", resp.StatusCode, body)
	}

	// A team backup grant adds the second backup to the same user via union.
	team, err := a.store.CreateTeam(ctx, "Photo team", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.UpdateTeam(ctx, team.ID, team.Name, []int64{user.ID}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetTeamBackupGrants(ctx, team.ID, []BackupGrant{{MachineID: m1.ID, BackupID: "DB-2"}}); err != nil {
		t.Fatal(err)
	}
	resp, body = clientGet(t, client, a.url("/jobs"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Secret Photos") || !strings.Contains(string(body), "Allowed Docs") || strings.Contains(string(body), "Other Docs") {
		t.Fatalf("team backup grant jobs = %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/alerts?resolved=1"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Secret Photos") {
		t.Fatalf("team backup grant alerts = %d", resp.StatusCode)
	}
	if err := a.store.DeleteTeam(ctx, team.ID); err != nil {
		t.Fatal(err)
	}
	resp, body = clientGet(t, client, a.url("/jobs"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "Secret Photos") || !strings.Contains(string(body), "Allowed Docs") {
		t.Fatalf("post team delete jobs = %d", resp.StatusCode)
	}

	// Backup-granted users still get no admin pages and machine-less direct backup grants are rejected from other machines.
	resp, _ = clientGet(t, client, a.url("/users"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("backup-granted user /users = %d", resp.StatusCode)
	}
	// Verify a direct grant form update clears/keeps backup grants properly.
	resp, page = a.postForm("/users/"+itoa(user.ID)+"/update", map[string][]string{
		"role": {"user"}, "enabled": {"1"}, "backups": {m1.ID + "|DB-2"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "User updated") {
		t.Fatalf("update backup grants = %d %.300s", resp.StatusCode, page)
	}
	resp, body = clientGet(t, client, a.url("/jobs"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Secret Photos") || strings.Contains(string(body), "Allowed Docs") {
		t.Fatalf("updated backup grant jobs = %d", resp.StatusCode)
	}
}

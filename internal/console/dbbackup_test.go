package console

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManualRetentionCleanupAndResolvedAlertClear(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	old := time.Now().UTC().AddDate(0, 0, -60)
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "old-resolved", Kind: "backup_failed", Severity: "error", Title: "Old failure"}, old); err != nil {
		t.Fatal(err)
	}
	if err := a.store.ResolveAlert(ctx, "old-resolved", old.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddEvent(ctx, "info", "system", "", "Old event", old); err != nil {
		t.Fatal(err)
	}
	resp, page := a.postForm("/settings/database/clear-alerts", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Resolved alert history older") {
		t.Fatalf("clear alerts: %d %.200s", resp.StatusCode, page)
	}
	if alerts, _ := a.store.ListAlerts(ctx, AlertFilter{IncludeResolved: true}); len(alerts) != 0 {
		t.Fatalf("old resolved alerts remain: %+v", alerts)
	}
	resp, page = a.postForm("/settings/database/prune", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Retention cleanup ran") {
		t.Fatalf("run prune: %d %.200s", resp.StatusCode, page)
	}
	if events, _ := a.store.ListEvents(ctx, EventFilter{Limit: 100}); len(events) > 0 {
		for _, e := range events {
			if e.Message == "Old event" {
				t.Fatalf("old event remains after prune: %+v", events)
			}
		}
	}
}

func TestDatabaseBackupAndRestoreStaging(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	seedMachine(t, a.store, t0, "upload-backup-machine", "Backup Box")

	resp, backupBytes := a.get("/settings/database/backup")
	if resp.StatusCode != http.StatusOK || len(backupBytes) == 0 || !strings.Contains(resp.Header.Get("Content-Disposition"), "dupliconsole-backup-") {
		t.Fatalf("backup download = %d len=%d", resp.StatusCode, len(backupBytes))
	}
	snap := filepath.Join(t.TempDir(), "snapshot.db")
	if err := os.WriteFile(snap, backupBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDatabaseFile(snap); err != nil {
		t.Fatalf("backup snapshot invalid: %v", err)
	}

	// Staging a valid restore through the multipart UI route.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", a.csrf)
	part, _ := mw.CreateFormFile("database", "backup.db")
	_, _ = part.Write(backupBytes)
	_ = mw.Close()
	httpReq, _ := http.NewRequest(http.MethodPost, a.url("/settings/database/restore"), &buf)
	httpReq.Header.Set("Content-Type", mw.FormDataContentType())
	httpResp, err := a.client.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(httpResp.Body)
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Database restore uploaded and validated") || !a.store.PendingRestore() {
		t.Fatalf("stage restore = %d %.300s pending=%v", httpResp.StatusCode, body, a.store.PendingRestore())
	}
	// Invalid uploads are rejected and leave no pending restore.
	_ = os.Remove(filepath.Join(filepath.Dir(a.store.path), pendingRestoreName))
	var badBuf bytes.Buffer
	mw = multipart.NewWriter(&badBuf)
	_ = mw.WriteField("csrf", a.csrf)
	part, _ = mw.CreateFormFile("database", "bad.db")
	_, _ = part.Write([]byte("not a sqlite database"))
	_ = mw.Close()
	badReq, _ := http.NewRequest(http.MethodPost, a.url("/settings/database/restore"), &badBuf)
	badReq.Header.Set("Content-Type", mw.FormDataContentType())
	badResp, err := a.client.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badBody, _ := io.ReadAll(badResp.Body)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusOK || !strings.Contains(string(badBody), "not a valid DupliConsole SQLite database") || a.store.PendingRestore() {
		t.Fatalf("invalid restore = %d pending=%v %.200s", badResp.StatusCode, a.store.PendingRestore(), badBody)
	}

	// Staged restore is applied before opening the store on restart.
	dir := t.TempDir()
	old, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	seedMachine(t, old, t0, "old-machine", "Old Box")
	_ = old.Close()
	if err := os.WriteFile(filepath.Join(dir, pendingRestoreName), backupBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	restored, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("open restored store: %v", err)
	}
	defer restored.Close()
	if _, err := restored.FindMachineByReportedID(ctx, "old-machine"); err == nil {
		t.Fatal("staged restore did not replace old database")
	}
	if _, err := restored.FindMachineByReportedID(ctx, "upload-backup-machine"); err != nil {
		t.Fatalf("restored database missing backup machine: %v", err)
	}
	if _, _, err := restored.GetSetting(ctx, "security.allowlist.dashboard"); err != nil {
		t.Fatal(err)
	}
}

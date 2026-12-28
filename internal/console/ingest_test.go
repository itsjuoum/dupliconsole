package console

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func seedMachine(t *testing.T, s *Store, now time.Time, reportedID, name string) Machine {
	t.Helper()
	ctx := context.Background()
	tokenHash := sha256Hex("seed-token-" + reportedID + "-" + name)
	if _, err := s.CreateEnrollmentToken(ctx, "seed", tokenHash, "seed", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e := Enrollment{ID: newRandomID(8), MachineID: reportedID, MachineName: name, OS: "Linux", Version: "2.4.1.2", PackageType: "Docker", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	m, err := s.EnrollWithToken(ctx, tokenHash, e, newMachineIDForTest("m"), newMachineIDForTest("t"), now)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func newMachineIDForTest(prefix string) string { return prefix + "_" + newRandomID(8) }

func activityJSON(t *testing.T, v map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func completionJSON(t *testing.T, v map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestActivityAndCompletionDeduplicateAndFinalize(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, s, t0, "reported-1", "Office NAS")
	meta := map[string]any{
		"duplicatiVersion": "2.4.1.2", "machineId": "reported-1", "backupId": "DB-1",
		"backupName": "Documents", "machineName": "Office NAS", "destinationType": "file",
	}
	base := func(status string, at time.Time, extra map[string]any) map[string]any {
		v := map[string]any{
			"operation": "Backup", "status": status, "startedUtc": t0.Format(time.RFC3339Nano),
			"reportedUtc": at.Format(time.RFC3339Nano), "isCompleted": status == "Completed" || status == "Failed",
			"backendEvents": 3, "logEntries": 5, "recentLogLines": []string{"line one", "line two"},
			"metadata": meta,
		}
		for k, val := range extra {
			v[k] = val
		}
		return v
	}

	run, changed, err := s.IngestActivity(ctx, m.ID, activityJSON(t, base("Started", t0.Add(time.Second), nil)), t0.Add(time.Second))
	if err != nil || !changed || run.Status != RunRunning {
		t.Fatalf("started: run=%+v changed=%v err=%v", run, changed, err)
	}
	if run.Operation != "Backup" || run.BackupID != "DB-1" || run.BackupName != "Documents" {
		t.Fatalf("unexpected run identity: %+v", run)
	}

	progressAt := t0.Add(30 * time.Second)
	progress := base("Progress", progressAt, map[string]any{
		"progress": map[string]any{
			"phase": "Backup_ProcessingFiles", "progress": 0.5, "filesProcessed": 12, "fileSizeProcessed": 2048,
			"fileCount": 24, "fileSize": 4096, "countingFiles": false, "currentFilename": nil, "currentFileOffset": 100, "activeTransfers": 2,
		},
	})
	run, changed, err = s.IngestActivity(ctx, m.ID, activityJSON(t, progress), progressAt)
	if err != nil || !changed {
		t.Fatalf("progress: changed=%v err=%v", changed, err)
	}
	if run.Progress != 0.5 || run.FilesProcessed != 12 || run.BytesProcessed != 2048 || run.Phase != "Backup_ProcessingFiles" || run.ActiveTransfers != 2 {
		t.Fatalf("progress fields not applied: %+v", run)
	}

	completedAt := t0.Add(60 * time.Second)
	completed := base("Completed", completedAt, map[string]any{
		"errorMessage":   "2 files could not be read",
		"isCompleted":    true,
		"recentLogLines": []string{"line two", "warning: 2 files could not be read"},
	})
	run, changed, err = s.IngestActivity(ctx, m.ID, activityJSON(t, completed), completedAt)
	if err != nil || !changed {
		t.Fatalf("completed: changed=%v err=%v", changed, err)
	}
	if run.Status != RunWarning || run.Progress != 1 || run.EndedAt == nil || !run.EndedAt.Equal(completedAt) {
		t.Fatalf("activity completion mapping wrong: %+v", run)
	}
	if run.ErrorMessage != "2 files could not be read" {
		t.Fatalf("error message lost: %q", run.ErrorMessage)
	}

	// Replaying the terminal snapshot (with or without its error text) must not
	// turn the warning into a success or add another completion event.
	for _, replay := range []map[string]any{
		completed,
		base("Completed", completedAt.Add(time.Second), map[string]any{"isCompleted": true}),
	} {
		run, changed, err = s.IngestActivity(ctx, m.ID, activityJSON(t, replay), completedAt.Add(2*time.Second))
		if err != nil || changed {
			t.Fatalf("completed replay: changed=%v err=%v", changed, err)
		}
		if run.Status != RunWarning || run.ErrorMessage != "2 files could not be read" || run.Progress != 1 {
			t.Fatalf("completed replay changed the warning: %+v", run)
		}
	}
	replayEvents, _ := s.ListEvents(ctx, EventFilter{Category: "job", MachineID: m.ID})
	if len(replayEvents) != 2 {
		t.Fatalf("completed replays added events: %d", len(replayEvents))
	}

	end := t0.Add(70 * time.Second)
	completion := completionJSON(t, map[string]any{
		"Data": map[string]any{
			"MainOperation": "Backup", "ParsedResult": "Warning", "BeginTime": t0.Format(time.RFC3339Nano),
			"EndTime": end.Format(time.RFC3339Nano), "Duration": "00:01:10",
		},
		"Extra": map[string]any{
			"OperationName": "Backup", "backup-id": "DB-1", "backup-name": "Documents", "machine-id": "reported-1",
		},
		"LogLines":  []string{"[Info] Backup started", "[Warning] 2 files could not be read"},
		"Exception": nil,
	})
	run, changed, err = s.IngestCompletion(ctx, m.ID, completion, end.Add(time.Second))
	if err != nil || !changed {
		t.Fatalf("completion: changed=%v err=%v", changed, err)
	}
	if run.Result != "Warning" || run.Status != RunWarning || len(run.CompletionLogs) != 2 {
		t.Fatalf("completion fields wrong: %+v", run)
	}
	if !run.EndedAt.Equal(end) {
		t.Fatalf("completion end = %v, want %v", run.EndedAt, end)
	}
	if run.ErrorMessage != "2 files could not be read" {
		t.Fatalf("completion warning wiped the activity error message: %q", run.ErrorMessage)
	}

	runs, _ := s.ListRuns(ctx, RunFilter{MachineID: m.ID})
	if len(runs) != 1 {
		t.Fatalf("expected 1 run after completion correlation, got %d", len(runs))
	}
	eventsBefore, _ := s.ListEvents(ctx, EventFilter{Category: "job", MachineID: m.ID})
	if len(eventsBefore) != 2 {
		t.Fatalf("expected exactly start and finish events after completion, got %d: %+v", len(eventsBefore), eventsBefore)
	}
	// Duplicate completion delivery must not duplicate runs or events.
	run, changed, err = s.IngestCompletion(ctx, m.ID, completion, end.Add(5*time.Second))
	if err != nil || changed {
		t.Fatalf("duplicate completion changed=%v err=%v", changed, err)
	}
	runs, _ = s.ListRuns(ctx, RunFilter{MachineID: m.ID})
	eventsAfter, _ := s.ListEvents(ctx, EventFilter{Category: "job", MachineID: m.ID})
	if len(runs) != 1 || len(eventsAfter) != len(eventsBefore) {
		t.Fatalf("duplicate completion created data: runs=%d events=%d -> %d", len(runs), len(eventsBefore), len(eventsAfter))
	}

	// Late progress must not reopen a finalized run.
	late := base("Progress", completedAt.Add(90*time.Second), map[string]any{
		"progress": map[string]any{"phase": "Backup_ProcessingFiles", "progress": 0.2, "filesProcessed": 1},
	})
	run, changed, err = s.IngestActivity(ctx, m.ID, activityJSON(t, late), completedAt.Add(90*time.Second))
	if err != nil || changed || run.Status != RunWarning || run.Progress != 1 {
		t.Fatalf("late progress reopened run: changed=%v run=%+v err=%v", changed, run, err)
	}
}

func TestCompletionOnlyCreatesFailedRunWithException(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	m := seedMachine(t, s, now, "reported-2", "Laptop")
	start := now.Add(-5 * time.Minute)
	end := now.Add(-4 * time.Minute)
	body := completionJSON(t, map[string]any{
		"Data": map[string]any{
			"MainOperation": "Backup", "ParsedResult": "Fatal",
			"BeginTime": start.Format(time.RFC3339Nano), "EndTime": end.Format(time.RFC3339Nano),
		},
		"Extra":     map[string]any{"OperationName": "Backup", "backup-id": "DB-9", "backup-name": "Photos"},
		"LogLines":  []string{"fatal line"},
		"Exception": "Duplicati.Library.Interface.FolderMissingException: source missing",
	})
	run, changed, err := s.IngestCompletion(ctx, m.ID, body, now)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if run.Status != RunFailed || run.Result != "Fatal" || run.ErrorMessage == "" || run.Progress != 1 {
		t.Fatalf("unexpected failed run: %+v", run)
	}
	if len(run.Logs()) != 1 || run.Logs()[0] != "fatal line" {
		t.Fatalf("logs missing: %+v", run.Logs())
	}
}

func TestIngestRejectsMalformedReports(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()
	m := seedMachine(t, s, now, "reported-3", "Box")
	if _, _, err := s.IngestActivity(ctx, m.ID, []byte(`{"operation":"Backup","status":"Exploded"}`), now); err == nil {
		t.Fatal("unknown activity status accepted")
	}
	if _, _, err := s.IngestActivity(ctx, m.ID, []byte(`not json`), now); err == nil {
		t.Fatal("invalid activity JSON accepted")
	}
	if _, _, err := s.IngestCompletion(ctx, m.ID, []byte(`{"Extra":{}}`), now); err == nil {
		t.Fatal("completion without Data accepted")
	}
}

func TestConcurrentDuplicateCompletionCreatesOneRunAndOneEventPair(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	m := seedMachine(t, s, now, "reported-race", "Race Box")
	start, end := now.Add(-2*time.Minute), now.Add(-time.Minute)
	body := completionJSON(t, map[string]any{
		"Data": map[string]any{
			"MainOperation": "Backup", "ParsedResult": "Success",
			"BeginTime": start.Format(time.RFC3339Nano), "EndTime": end.Format(time.RFC3339Nano),
		},
		"Extra": map[string]any{"OperationName": "Backup", "backup-id": "DB-race", "backup-name": "Race"},
	})

	const workers = 8
	startGate := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			_, _, err := s.IngestCompletion(ctx, m.ID, body, now)
			errs <- err
		}()
	}
	close(startGate)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ingest: %v", err)
		}
	}
	runs, err := s.ListRuns(ctx, RunFilter{MachineID: m.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("concurrent duplicate delivery created %d runs, want 1", len(runs))
	}
	events, _ := s.ListEvents(ctx, EventFilter{Category: "job", MachineID: m.ID})
	if len(events) != 2 {
		t.Fatalf("concurrent duplicate delivery created unexpected events: %d", len(events))
	}
}

func TestPruneRetentionAndStaleRuns(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()
	m := seedMachine(t, s, now, "reported-4", "Box")

	old := now.Add(-40 * 24 * time.Hour)
	oldRun := Run{
		ID: newRandomID(8), MachineID: m.ID, BackupID: "old", BackupName: "Old", Operation: "Backup",
		StartedAt: old, Status: RunSuccess, Result: "Success", CreatedAt: old, UpdatedAt: old.Add(time.Minute),
	}
	if err := s.InsertRun(ctx, &oldRun); err != nil {
		t.Fatal(err)
	}
	staleStart := now.Add(-2 * time.Hour)
	stale := Run{
		ID: newRandomID(8), MachineID: m.ID, BackupID: "stale", BackupName: "Stale", Operation: "Backup",
		StartedAt: staleStart, Status: RunRunning, CreatedAt: staleStart, UpdatedAt: now.Add(-30 * time.Minute),
	}
	if err := s.InsertRun(ctx, &stale); err != nil {
		t.Fatal(err)
	}
	if err := s.AddEvent(ctx, "info", "system", "", "old event", now.Add(-40*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Prune(ctx, now, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetRun(ctx, oldRun.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old run survived retention: %v", err)
	}
	got, err := s.GetRun(ctx, stale.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != RunInterrupted || got.EndedAt == nil {
		t.Fatalf("stale running job was not marked interrupted: %+v", got)
	}
	events, _ := s.ListEvents(ctx, EventFilter{Limit: 100})
	if len(events) != 0 {
		t.Fatalf("old event survived retention: %+v", events)
	}
}

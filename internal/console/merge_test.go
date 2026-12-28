package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMergeDuplicateServersUI(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	target := seedMachine(t, a.store, t0, "merge-target", "Target Box")
	source := seedMachine(t, a.store, t0, "merge-source", "Source Box")
	ingestCaseRun(t, a, target, "DB-1", "Target Docs", "Success", t0)
	ingestCaseRun(t, a, source, "DB-2", "Source Docs", "Fatal", t0.Add(time.Hour))
	if err := a.store.SetJobRule(ctx, JobRule{MachineID: source.ID, BackupID: "DB-2", BackupName: "Source Docs", NotifyMode: NotifyWarning, ScheduleMinutes: 60}, t0); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineProfile(ctx, source.ID, "", "", "Office"); err != nil {
		t.Fatal(err)
	}
	link, token := createLinkViaUI(t, a, "Merge link", "1", false)
	_ = link
	// Assign a config to the source machine to confirm assignments move.
	cfg, err := a.store.CreateBackupConfig(ctx, BackupConfig{Name: "Merged config", Status: ConfigSubmitted}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.ReplaceMachineConfigAssignments(ctx, source.ID, []int64{cfg.ID}, t0); err != nil {
		t.Fatal(err)
	}
	// Register source with an approval link? Not needed; create a variable directly.
	if err := a.store.SetMachineVariable(ctx, MachineVariable{MachineID: source.ID, Name: "folder", Value: "enc-x", Secret: false}, t0); err != nil {
		t.Fatal(err)
	}
	_ = token

	resp, page := a.get("/machines/" + target.ID)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Merge another machine into this one") || !strings.Contains(string(page), "Source Box") {
		t.Fatalf("merge UI missing: %d", resp.StatusCode)
	}
	resp, page = a.postForm("/machines/"+target.ID+"/merge", map[string][]string{"source_id": {source.ID}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Machine merged into this one") {
		t.Fatalf("merge action: %d %.300s", resp.StatusCode, page)
	}
	if _, err := a.store.GetMachine(ctx, source.ID); err == nil {
		t.Fatal("source machine still exists")
	}
	if _, err := a.store.GetMachine(ctx, target.ID); err != nil {
		t.Fatalf("target machine lost: %v", err)
	}
	// Both machines' runs now belong to target.
	rows, _ := a.store.ListRuns(ctx, RunFilter{MachineID: target.ID, Limit: 10})
	if len(rows) != 2 {
		t.Fatalf("merged runs = %d: %+v", len(rows), rows)
	}
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: source.ID, Limit: 10})
	if len(runs) != 0 {
		t.Fatalf("source runs remain: %d", len(runs))
	}
	rule, _ := a.store.GetJobRule(ctx, target.ID, "DB-2")
	if rule.NotifyMode != NotifyWarning || rule.ScheduleMinutes != 60 {
		t.Fatalf("merged job rule = %+v", rule)
	}
	if ids, _ := a.store.MachineConfigIDs(ctx, target.ID); len(ids) != 1 || ids[0] != cfg.ID {
		t.Fatalf("merged config assignments = %v", ids)
	}
	if v, err := a.store.GetMachineVariable(ctx, target.ID, "folder"); err != nil || v.Value != "enc-x" {
		t.Fatalf("merged variable = %+v err=%v", v, err)
	}
	// Source alerts/cases were moved to target and cases resolved on removal.
	alerts, _ := a.store.ListAlerts(ctx, AlertFilter{MachineID: target.ID, IncludeResolved: true})
	if len(alerts) == 0 {
		t.Fatal("merged alerts missing")
	}
	cases, _ := a.store.ListCases(ctx, CaseFilter{MachineIDs: []string{target.ID}})
	if len(cases) == 0 {
		t.Fatal("merged cases missing")
	}
	for _, c := range cases {
		if c.Status == CaseOpen && c.MachineID != target.ID {
			t.Fatalf("case not moved/resolved: %+v", c)
		}
	}
	// Invalid source is rejected.
	resp, page = a.postForm("/machines/"+target.ID+"/merge", map[string][]string{"source_id": {""}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "request could not be processed") {
		t.Fatalf("empty merge source accepted: %d", resp.StatusCode)
	}
}

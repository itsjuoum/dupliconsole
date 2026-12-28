package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func ingestCaseRun(t *testing.T, a *testApp, m Machine, backupID, name, result string, at time.Time) {
	t.Helper()
	body, _ := json.Marshal(completionPayload(m.ReportedMachineID, m.MachineName, backupID, name, result, at))
	var mp map[string]any
	_ = json.Unmarshal(body, &mp)
	if result == "Success" {
		mp["Data"].(map[string]any)["WarningsActualLength"], mp["Data"].(map[string]any)["Warnings"] = 0, []string{}
	}
	body, _ = json.Marshal(mp)
	if _, _, err := a.store.IngestCompletion(context.Background(), m.ID, body, at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestAlertCasesLifecycleAndTimeline(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "case-machine", "Case Box")

	// Cases are off by default and do not track alerts.
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0)
	if all, _ := a.store.ListCases(ctx, CaseFilter{}); len(all) != 0 {
		t.Fatalf("cases tracked while off: %+v", all)
	}
	resp, page := a.get("/cases")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alert cases are off") {
		t.Fatalf("cases off page = %d", resp.StatusCode)
	}
	resp, page = a.postForm("/cases/enable", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alert cases are on") {
		t.Fatalf("enable cases = %d %.200s", resp.StatusCode, page)
	}

	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0.Add(time.Hour))
	cases, _ := a.store.ListCases(ctx, CaseFilter{})
	if len(cases) != 1 || cases[0].Problem != "backup_failed" || cases[0].Incident != 1 || cases[0].Reports != 1 || cases[0].Status != CaseOpen {
		t.Fatalf("opened case = %+v", cases)
	}
	c := cases[0]
	events, _ := a.store.ListCaseEvents(ctx, c.ID, 20)
	if len(events) != 1 || events[0].Kind != caseOpened || events[0].Incident != 1 || events[0].Source != "backup report" {
		t.Fatalf("opened events = %+v", events)
	}

	// A second failed report repeats the same case and counts it.
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0.Add(2*time.Hour))
	c, _ = a.store.GetCase(ctx, c.ID)
	if c.Reports != 2 || c.Incident != 1 || c.Status != CaseOpen {
		t.Fatalf("repeated case = %+v", c)
	}
	events, _ = a.store.ListCaseEvents(ctx, c.ID, 20)
	if len(events) != 2 || events[0].Kind != caseRepeated {
		t.Fatalf("repeated events = %+v", events)
	}

	// Warnings replace the failed case with a warning case and close the failed
	// case as "A later report".
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Warning", t0.Add(3*time.Hour))
	cases, _ = a.store.ListCases(ctx, CaseFilter{})
	if len(cases) != 2 {
		t.Fatalf("cases after warning = %+v", cases)
	}
	var failedCase, warningCase AlertCase
	for _, cc := range cases {
		if cc.Problem == "backup_failed" {
			failedCase = cc
		} else if cc.Problem == "backup_warning" {
			warningCase = cc
		}
	}
	if failedCase.Status != CaseResolved || failedCase.ResolvedReason != "A later report" || failedCase.ResolvedAt == nil {
		t.Fatalf("failed case not resolved by warning: %+v", failedCase)
	}
	if warningCase.Status != CaseOpen || warningCase.Incident != 1 {
		t.Fatalf("warning case = %+v", warningCase)
	}

	// Another failure closes the warning case and reopens the failed case as a
	// new incident that is not acknowledged.
	failedCase.AcknowledgedAt = nil
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0.Add(4*time.Hour))
	cases, _ = a.store.ListCases(ctx, CaseFilter{})
	for _, cc := range cases {
		if cc.Problem == "backup_warning" && cc.Status != CaseResolved {
			t.Fatalf("warning case not resolved by failure: %+v", cc)
		}
		if cc.Problem == "backup_failed" {
			failedCase = cc
		}
	}
	if failedCase.Incident != 2 || failedCase.Reports != 1 || failedCase.Status != CaseOpen || failedCase.AcknowledgedAt != nil {
		t.Fatalf("reopened failed case = %+v", failedCase)
	}
	events, _ = a.store.ListCaseEvents(ctx, failedCase.ID, 30)
	foundReopen := false
	for _, e := range events {
		if e.Kind == caseReopened && e.Incident == 2 {
			foundReopen = true
		}
	}
	if !foundReopen {
		t.Fatalf("reopen event missing: %+v", events)
	}

	// Acknowledging records the reference and timeline entry without closing.
	resp, page = a.postForm("/cases/"+itoa(failedCase.ID)+"/ack", map[string][]string{"reference": {"INC-4242"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Case acknowledged") {
		t.Fatalf("ack case = %d %.200s", resp.StatusCode, page)
	}
	acked, _ := a.store.GetCase(ctx, failedCase.ID)
	if acked.AcknowledgedAt == nil || acked.AcknowledgedRef != "INC-4242" || acked.Status != CaseOpen {
		t.Fatalf("acknowledged case = %+v", acked)
	}
	if events, _ := a.store.ListCaseEvents(ctx, failedCase.ID, 30); len(events) < 1 || events[0].Kind != caseAcknowledged {
		t.Fatalf("ack timeline = %+v", events)
	}
	resp, page = a.get("/cases/" + itoa(failedCase.ID))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "INC-4242") || !strings.Contains(string(page), "Case history") || !strings.Contains(string(page), "Related alerts") {
		t.Fatalf("case detail page = %d", resp.StatusCode)
	}
	resp, page = a.get("/cases")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Backup failed") || !strings.Contains(string(page), "Incident 2") {
		t.Fatalf("cases list = %d", resp.StatusCode)
	}

	// A successful backup resolves the case.
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Success", t0.Add(5*time.Hour))
	failedCase, _ = a.store.GetCase(ctx, failedCase.ID)
	if failedCase.Status != CaseResolved || failedCase.ResolvedReason != "A successful backup" {
		t.Fatalf("success did not resolve case: %+v", failedCase)
	}

	// A manual resolve closes a reopened case and records the note.
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0.Add(6*time.Hour))
	failedCase, _ = a.store.GetCase(ctx, failedCase.ID)
	if failedCase.Incident != 3 || failedCase.Status != CaseOpen {
		t.Fatalf("case did not reopen as incident 3: %+v", failedCase)
	}
	resp, page = a.postForm("/cases/"+itoa(failedCase.ID)+"/resolve", map[string][]string{"note": {"Ticket fixed"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Case resolved by hand") || !strings.Contains(string(page), "Ticket fixed") {
		t.Fatalf("resolve case = %d %.200s", resp.StatusCode, page)
	}
	failedCase, _ = a.store.GetCase(ctx, failedCase.ID)
	if failedCase.Status != CaseResolved || failedCase.ResolvedReason != "Closed by hand" {
		t.Fatalf("manual resolved case = %+v", failedCase)
	}

	// Turning cases off stops new tracking without deleting history.
	resp, page = a.postForm("/cases/disable", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alert cases are off") {
		t.Fatalf("disable cases = %d", resp.StatusCode)
	}
	before, _ := a.store.ListCases(ctx, CaseFilter{})
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0.Add(7*time.Hour))
	after, _ := a.store.ListCases(ctx, CaseFilter{})
	if len(after) != len(before) {
		t.Fatalf("cases tracked while off: before=%d after=%d", len(before), len(after))
	}
}

func TestAlertCaseMonitoringRestoreAndExpiry(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := s.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	m := seedMachine(t, s, now, "case-store", "Store Box")

	// Missed backup alert opens a backup_missed case; resolving the alert
	// resolves the case.
	_, _, err := s.RaiseAlert(ctx, Alert{
		Fingerprint: "job:" + m.ID + ":DB-1:overdue", Kind: "backup_overdue", Severity: "warning",
		MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", Title: "Backup is overdue: Docs",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ResolveAlert(ctx, "job:"+m.ID+":DB-1:overdue", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	cases, _ := s.ListCases(ctx, CaseFilter{Status: CaseResolved})
	if len(cases) != 1 || cases[0].Problem != "backup_missed" || cases[0].ResolvedReason != "A later report" {
		t.Fatalf("missed case = %+v", cases)
	}

	// Abnormality case stays open until both changed-files and slow alerts clear.
	_, _, _ = s.RaiseAlert(ctx, Alert{Fingerprint: m.ID + "|DB-1|changed", Kind: "backup_changed_files", Severity: "warning", MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", RunID: "r1", Title: "Changed files"}, now)
	_, _, _ = s.RaiseAlert(ctx, Alert{Fingerprint: m.ID + "|DB-1|slow", Kind: "backup_slow", Severity: "warning", MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", RunID: "r1", Title: "Slow backup"}, now)
	abnList, _ := s.ListCases(ctx, CaseFilter{Status: CaseOpen})
	var abn AlertCase
	for _, c := range abnList {
		if c.Problem == "backup_abnormality" {
			abn = c
		}
	}
	if abn.ID == 0 || abn.Reports < 1 {
		t.Fatalf("abnormality case = %+v (all=%+v)", abn, abnList)
	}
	// A new run on the same open alerts counts as a repeated report.
	beforeReports := abn.Reports
	_, _, _ = s.RaiseAlert(ctx, Alert{Fingerprint: m.ID + "|DB-1|changed", Kind: "backup_changed_files", Severity: "warning", MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", RunID: "r2", Title: "Changed files"}, now.Add(time.Minute))
	abn, _ = s.GetCase(ctx, abn.ID)
	if abn.Reports != beforeReports+1 {
		t.Fatalf("abnormality repeat count = %d, want %d", abn.Reports, beforeReports+1)
	}
	_ = s.ResolveAlert(ctx, m.ID+"|DB-1|changed", now.Add(2*time.Minute))
	abn, _ = s.GetCase(ctx, abn.ID)
	if abn.Status != CaseOpen {
		t.Fatalf("abnormality resolved while slow alert active: %+v", abn)
	}
	_ = s.ResolveAlert(ctx, m.ID+"|DB-1|slow", now.Add(3*time.Minute))
	abn, _ = s.GetCase(ctx, abn.ID)
	if abn.Status != CaseResolved || abn.ResolvedReason != "A successful backup" {
		t.Fatalf("abnormality not resolved: %+v", abn)
	}

	// Restore test failed case is opened by ingestion and resolved by a pass.
	failBegin, failEnd := now.Add(4*time.Hour), now.Add(4*time.Hour+time.Minute)
	failBody, _ := json.Marshal(restoreTestReportBody("case-store", "DB-1", "Docs", "Error", failBegin, failEnd))
	if _, _, err := s.IngestCompletion(ctx, m.ID, failBody, failEnd.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var rtCase AlertCase
	for _, c := range mustCases(t, s, CaseFilter{Status: CaseOpen}) {
		if c.Problem == "restore_test_failed" {
			rtCase = c
		}
	}
	if rtCase.ID == 0 {
		t.Fatal("restore test failed case not opened")
	}
	passBegin, passEnd := failEnd.Add(time.Hour), failEnd.Add(time.Hour+time.Minute)
	passBody, _ := json.Marshal(restoreTestReportBody("case-store", "DB-1", "Docs", "Success", passBegin, passEnd))
	if _, _, err := s.IngestCompletion(ctx, m.ID, passBody, passEnd.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	rtCase, _ = s.GetCase(ctx, rtCase.ID)
	if rtCase.Status != CaseResolved || rtCase.ResolvedReason != "A passing restore test" {
		t.Fatalf("restore test case after pass = %+v", rtCase)
	}

	// Restore test overdue case resolves when the policy check sees it recovered.
	_, _, _ = s.RaiseAlert(ctx, Alert{Fingerprint: "restoretest:" + m.ID + ":DB-1:overdue:1", Kind: "restore_test_overdue", Severity: "error", MachineID: m.ID, BackupID: "DB-1", BackupName: "Docs", Title: "Restore test overdue: Docs"}, now)
	overdueCase := AlertCase{}
	for _, c := range mustCases(t, s, CaseFilter{Status: CaseOpen}) {
		if c.Problem == "restore_test_overdue" {
			overdueCase = c
		}
	}
	if overdueCase.ID == 0 {
		t.Fatal("restore test overdue case not opened")
	}
	_ = s.ResolveCaseProblem(ctx, m.ID, "DB-1", "restore_test_overdue", "A passing restore test", "restore test policy", "", "passed", now)
	if c, _ := s.GetCase(ctx, overdueCase.ID); c.Status != CaseResolved {
		t.Fatalf("overdue case not resolved: %+v", c)
	}

	// Expiry closes cases with no report for 30 days and records the reason.
	_, _, _ = s.RaiseAlert(ctx, Alert{Fingerprint: "expire-test", Kind: "backup_failed", Severity: "error", MachineID: m.ID, BackupID: "DB-2", BackupName: "Old", Title: "Backup failed: Old"}, now)
	if err := s.ExpireCases(ctx, now.Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, c := range mustCases(t, s, CaseFilter{Status: CaseResolved}) {
		if c.BackupID == "DB-2" && c.Problem == "backup_failed" {
			if c.ResolvedReason != "Expired" || c.ResolvedAt == nil {
				t.Fatalf("expired case = %+v", c)
			}
			ev, _ := s.ListCaseEvents(ctx, c.ID, 20)
			found := false
			for _, e := range ev {
				if e.Kind == caseResolvedKind && strings.Contains(e.Detail, "Expired") {
					found = true
				}
			}
			if !found {
				t.Fatalf("expiry event missing: %+v", ev)
			}
		}
	}

	// Deleting a machine expires its open cases while keeping the case record
	// with the machine name snapshot.
	_, _, _ = s.RaiseAlert(ctx, Alert{Fingerprint: "delete-machine-case", Kind: "backup_failed", Severity: "error", MachineID: m.ID, BackupID: "DB-3", BackupName: "Bye", Title: "Backup failed: Bye"}, now)
	if err := s.DeleteMachine(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	foundDeleted := false
	for _, c := range mustCases(t, s, CaseFilter{Status: CaseResolved}) {
		if c.BackupID == "DB-3" {
			foundDeleted = true
			if c.ResolvedReason != "Expired" || c.MachineName != "Store Box" {
				t.Fatalf("deleted machine case = %+v", c)
			}
		}
	}
	if !foundDeleted {
		t.Fatal("case for deleted machine missing")
	}
}

func mustCases(t *testing.T, s *Store, f CaseFilter) []AlertCase {
	t.Helper()
	cases, err := s.ListCases(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

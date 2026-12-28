package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMonitoringAnalysisLearningOutliersSlowAndMissed(t *testing.T) {
	// Stable baseline then one outlier: the outlier is reported, normal values are not.
	var files []monitorSample
	for i := 0; i < 6; i++ {
		files = append(files, monitorSample{Value: 100, Label: "base"})
	}
	files = append(files, monitorSample{Value: 101, Label: "plus one"}, monitorSample{Value: 1000, Label: "outlier"}, monitorSample{Value: 100, Label: "back"})
	a := analyseMonitoring("modified_files", files, 5, 30, 3)
	if a.Judged != 4 || a.Flagged != 1 {
		t.Fatalf("files analysis judged=%d flagged=%d points=%+v", a.Judged, a.Flagged, a.Points)
	}
	out := a.Points[7]
	if !out.Flagged || out.Verdict != "above" {
		t.Fatalf("outlier not flagged: %+v", out)
	}
	if a.Points[6].Flagged {
		t.Fatalf("single file change should be normal: %+v", a.Points[6])
	}

	// Three reports in a row above the range become a new level; later values at
	// the new level are normal.
	var newLevel []monitorSample
	for i := 0; i < 4; i++ {
		newLevel = append(newLevel, monitorSample{Value: 100, Label: "base"})
	}
	newLevel = append(newLevel, monitorSample{Value: 1000, Label: "n1"}, monitorSample{Value: 1000, Label: "n2"}, monitorSample{Value: 1000, Label: "n3"}, monitorSample{Value: 1000, Label: "n4"})
	a = analyseMonitoring("modified_files", newLevel, 3, 30, 3)
	if len(a.Points) != 8 || !a.Points[6].NewLevel {
		t.Fatalf("third same-direction report did not mark new level: %+v", a.Points)
	}
	if a.Points[7].Flagged {
		t.Fatalf("value at new level flagged again: %+v", a.Points[7])
	}

	// Duration slow increase accumulates small increases and flags when the sum
	// crosses twice the tolerance even though no single report is outside range.
	var durations []monitorSample
	for i := 0; i < 4; i++ {
		durations = append(durations, monitorSample{Value: 2400, Label: "base"})
	}
	for i := 1; i <= 15; i++ {
		durations = append(durations, monitorSample{Value: 2400 + float64(i)*120, Label: "slower"})
	}
	a = analyseMonitoring("duration", durations, 4, 30, 3)
	if a.Judged != 15 || a.Flagged == 0 {
		t.Fatalf("duration slow increase not flagged: judged=%d flagged=%d", a.Judged, a.Flagged)
	}
	slow := false
	for _, p := range a.Points {
		if p.Verdict == "slow_increase" {
			slow = true
		}
	}
	if !slow {
		t.Fatalf("no slow_increase verdict: %+v", a.Points)
	}

	// Missed backups only have an upper limit: an unusually long gap is flagged,
	// a normal gap is not.
	var gaps []monitorSample
	for i := 0; i < 5; i++ {
		gaps = append(gaps, monitorSample{Value: 3600, Label: "hourly"})
	}
	gaps = append(gaps, monitorSample{Value: 3700, Label: "normal"})
	gaps = append(gaps, monitorSample{Value: 40000, Label: "missed"})
	a = analyseMonitoring("missed", gaps, 4, 30, 3)
	if a.Points[len(a.Points)-2].Flagged {
		t.Fatalf("normal missed gap flagged: %+v", a.Points[len(a.Points)-2])
	}
	if !a.Points[len(a.Points)-1].Flagged {
		t.Fatalf("long missed gap not flagged: %+v", a.Points[len(a.Points)-1])
	}

	// Preview links include exact point values for hover/focus.
	preview := buildMonitoringPreview("modified_files", a, 3)
	if preview == nil || !preview.HasData || len(preview.Points) == 0 || preview.Points[0].Tooltip == "" {
		t.Fatalf("preview build = %+v", preview)
	}
}

func ingestMonitoringRun(t *testing.T, a *testApp, m Machine, backupID, name string, at time.Time, duration time.Duration, modified int64) {
	t.Helper()
	body, _ := json.Marshal(completionPayload(m.ReportedMachineID, m.MachineName, backupID, name, "Success", at))
	var mp map[string]any
	_ = json.Unmarshal(body, &mp)
	data := mp["Data"].(map[string]any)
	data["WarningsActualLength"], data["Warnings"] = 0, []string{}
	data["EndTime"] = at.Add(duration).Format(time.RFC3339Nano)
	data["ModifiedFiles"] = modified
	body, _ = json.Marshal(mp)
	if _, _, err := a.store.IngestCompletion(context.Background(), m.ID, body, at.Add(duration+time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestMonitoringProfilesHTTPPreviewAndAlerts(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "monitor-machine", "Monitor Box")

	// Create a modified-files profile through the UI.
	resp, page := a.postForm("/monitoring/profiles", map[string][]string{
		"name": {"Changed files"}, "kind": {"modified_files"}, "enabled": {"1"},
		"learning_reports": {"3"}, "threshold_percent": {"30"}, "tolerance": {"3"},
		"machine_pattern": {"Monitor-*"}, "backup_pattern": {"Doc*"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Monitoring profile saved") || !strings.Contains(string(page), "Changed files") {
		t.Fatalf("create monitoring profile: %d %.300s", resp.StatusCode, page)
	}
	profiles, _ := a.store.ListMonitoringProfiles(ctx)
	if len(profiles) != 1 || profiles[0].Kind != "modified_files" || profiles[0].LearningReports != 3 || !profiles[0].Enabled {
		t.Fatalf("stored monitoring profile = %+v", profiles)
	}

	// Three learning runs and one normal run do not alert.
	for i, mod := range []int64{100, 101, 99, 100} {
		ingestMonitoringRun(t, a, m, "DB-1", "Docs", t0.Add(time.Duration(i+1)*time.Hour), 2*time.Minute, mod)
	}
	now := t0.Add(6 * time.Hour)
	srv := &Server{store: a.store, log: testLogger(), hub: a.app.hub}
	srv.checkMonitoringProfiles(ctx, now)
	if alerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "backup_changed_files"}); len(alerts) != 0 {
		t.Fatalf("normal monitoring runs raised alerts: %+v", alerts)
	}

	// The preview page shows the chart and summary for this backup.
	key := m.ID + "|DB-1"
	resp, page = a.get("/monitoring?preview=1&kind=modified_files&learning=3&threshold=30&tolerance=3&backup=" + key)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Number of modified files preview") || !strings.Contains(string(page), "data-chart-value") || !strings.Contains(string(page), "would have been reported") {
		t.Fatalf("monitoring preview page = %d %.300s", resp.StatusCode, page)
	}

	// A huge change raises an alert and the next normal run resolves it.
	ingestMonitoringRun(t, a, m, "DB-1", "Docs", t0.Add(7*time.Hour), 2*time.Minute, 5000)
	srv.checkMonitoringProfiles(ctx, t0.Add(8*time.Hour))
	alerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "backup_changed_files"})
	if len(alerts) != 1 || !strings.Contains(alerts[0].Detail, "Changed files") {
		t.Fatalf("monitoring profile alert = %+v", alerts)
	}
	ingestMonitoringRun(t, a, m, "DB-1", "Docs", t0.Add(9*time.Hour), 2*time.Minute, 100)
	srv.checkMonitoringProfiles(ctx, t0.Add(10*time.Hour))
	if alerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "backup_changed_files"}); len(alerts) != 0 {
		t.Fatalf("monitoring alert not resolved: %+v", alerts)
	}

	// A missed-backup profile alerts when the gap exceeds the learned upper
	// limit and resolves when a new run arrives.
	resp, page = a.postForm("/monitoring/profiles", map[string][]string{
		"name": {"Missed hourly"}, "kind": {"missed"}, "enabled": {"1"},
		"learning_reports": {"3"}, "threshold_percent": {"30"}, "tolerance": {"3"},
		"backup_refs": {key},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Missed hourly") {
		t.Fatalf("create missed profile: %d %.200s", resp.StatusCode, page)
	}
	// Add regular hourly runs; last run start t0+12h, end +2m.
	for i := 10; i <= 12; i++ {
		ingestMonitoringRun(t, a, m, "DB-1", "Docs", t0.Add(time.Duration(i)*time.Hour), 2*time.Minute, 100)
	}
	srv.checkMonitoringProfiles(ctx, t0.Add(13*time.Hour))
	if alerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "backup_overdue"}); len(alerts) != 0 {
		t.Fatalf("missed alert raised too early: %+v", alerts)
	}
	srv.checkMonitoringProfiles(ctx, t0.Add(18*time.Hour))
	missed, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "backup_overdue"})
	if len(missed) != 1 || !strings.HasPrefix(missed[0].Fingerprint, "monitor:") || !strings.Contains(missed[0].Detail, "Missed hourly") {
		t.Fatalf("missed profile alert = %+v", missed)
	}
	ingestMonitoringRun(t, a, m, "DB-1", "Docs", t0.Add(18*time.Hour), 2*time.Minute, 100)
	srv.checkMonitoringProfiles(ctx, t0.Add(19*time.Hour))
	if alerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "backup_overdue"}); len(alerts) != 0 {
		t.Fatalf("missed alert not resolved by new report: %+v", alerts)
	}

	// Validation rejects invalid settings and deletes clean up.
	for _, form := range []map[string][]string{
		{"name": {"Bad kind"}, "kind": {"other"}, "learning_reports": {"3"}, "threshold_percent": {"30"}, "tolerance": {"3"}},
		{"name": {"Too few"}, "kind": {"missed"}, "learning_reports": {"2"}, "threshold_percent": {"30"}, "tolerance": {"3"}},
		{"name": {"Bad tolerance"}, "kind": {"duration"}, "learning_reports": {"3"}, "threshold_percent": {"30"}, "tolerance": {"11"}},
	} {
		resp, page := a.postForm("/monitoring/profiles", form, true)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Check the monitoring profile") {
			t.Fatalf("invalid monitoring profile accepted: %d %.200s", resp.StatusCode, page)
		}
	}
	resp, page = a.postForm("/monitoring/profiles/"+itoa(profiles[0].ID)+"/delete", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Monitoring profile deleted") {
		t.Fatalf("delete monitoring profile: %d %.200s", resp.StatusCode, page)
	}
}

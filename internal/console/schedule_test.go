package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestScheduleDaysAndNextRun(t *testing.T) {
	got, err := normalizeScheduleDays("friday, mon, WED, Mon")
	if err != nil || got != "Mon,Wed,Fri" {
		t.Fatalf("normalized days = %q err=%v", got, err)
	}
	if _, err := normalizeScheduleDays("Funday"); err == nil {
		t.Fatal("invalid weekday accepted")
	}
	if got, err := normalizeScheduleDays(""); err != nil || got != "" {
		t.Fatalf("empty days = %q err=%v", got, err)
	}
	for raw, want := range map[string]string{
		"2026-12-27T03:30:00Z":      "03:30",
		"2026-12-27T05:30:00+02:00": "03:30",
		"2026-12-27T03:30:00":       "03:30",
		"03:30:00":                  "03:30",
		"03:30":                     "03:30",
		"0001-01-01T00:00:00":       "",
		"":                          "",
		"not-a-time":                "",
	} {
		if got := parseDuplicatiScheduleTime(raw); got != want {
			t.Errorf("parseDuplicatiScheduleTime(%q) = %q, want %q", raw, got, want)
		}
	}
	fridayNoon := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	next, ok := nextScheduledRun(fridayNoon, "12:00", "Mon,Tue,Wed,Thu,Fri")
	if !ok || !next.Equal(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("next weekday run = %v ok=%v", next, ok)
	}
	next, ok = nextScheduledRun(time.Date(2026, 12, 28, 11, 59, 0, 0, time.UTC), "12:00", "Mon,Tue,Wed,Thu,Fri")
	if !ok || !next.Equal(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("same-day run = %v ok=%v", next, ok)
	}
	next, ok = nextScheduledRun(time.Date(2026, 12, 28, 11, 59, 0, 0, time.UTC), "12:00", "")
	if !ok || next.Day() != 28 {
		t.Fatalf("every-day run = %v ok=%v", next, ok)
	}
}

func TestOverdueUsesWeekdayScheduleAndJobRuleForm(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 25, 9, 55, 0, 0, time.UTC) // Friday
	m := seedMachine(t, a.store, t0.Add(-time.Hour), "schedule-machine", "Schedule Box")
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Success", t0)
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: m.ID, Limit: 1})
	if len(runs) != 1 {
		t.Fatal("run missing")
	}
	run := runs[0]
	resp, page := a.postForm("/jobs/"+run.ID+"/rule", map[string][]string{
		"notify_mode": {"error"}, "schedule_minutes": {"0"}, "tolerance_minutes": {"30"},
		"schedule_days": {"mon,tue,wed,thu,fri"}, "schedule_time": {"09:00"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Backup rule saved") {
		t.Fatalf("save weekday rule = %d %.200s", resp.StatusCode, page)
	}
	rule, _ := a.store.GetJobRule(ctx, m.ID, "DB-1")
	if rule.ScheduleDays != "Mon,Tue,Wed,Thu,Fri" || rule.ScheduleTime != "09:00" {
		t.Fatalf("saved schedule = %+v", rule)
	}
	// Invalid weekday is refused and keeps the saved schedule.
	resp, page = a.postForm("/jobs/"+run.ID+"/rule", map[string][]string{
		"notify_mode": {"error"}, "schedule_minutes": {"0"}, "tolerance_minutes": {"30"},
		"schedule_days": {"Funday"}, "schedule_time": {"09:00"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Choose a notification mode") {
		t.Fatalf("invalid weekday accepted: %d %.200s", resp.StatusCode, page)
	}
	if rule, _ := a.store.GetJobRule(ctx, m.ID, "DB-1"); rule.ScheduleDays != "Mon,Tue,Wed,Thu,Fri" {
		t.Fatalf("invalid save changed rule: %+v", rule)
	}
	// Next run after Friday 09:57 is Monday 09:00 + 30m tolerance = 09:30.
	srv := &Server{store: a.store, log: testLogger(), hub: a.app.hub}
	srv.checkOverdueAlerts(ctx, time.Date(2026, 12, 28, 9, 20, 0, 0, time.UTC))
	if alerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "backup_overdue"}); len(alerts) != 0 {
		t.Fatalf("scheduled overdue fired early: %+v", alerts)
	}
	srv.checkOverdueAlerts(ctx, time.Date(2026, 12, 28, 9, 31, 0, 0, time.UTC))
	alerts, _ := a.store.ListAlerts(ctx, AlertFilter{Kind: "backup_overdue"})
	if len(alerts) != 1 || !strings.Contains(alerts[0].Detail, "schedule 09:00 UTC") {
		t.Fatalf("scheduled overdue alert = %+v", alerts)
	}
}

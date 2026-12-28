package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMachineMultiSelectStatusAndTagFilters(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	m1 := seedMachine(t, a.store, t0, "multi-one", "Multi One")
	m2 := seedMachine(t, a.store, t0, "multi-two", "Multi Two")
	m3 := seedMachine(t, a.store, t0, "multi-three", "Multi Three")
	ingestCaseRun(t, a, m1, "DB-1", "Docs", "Success", t0)
	ingestCaseRun(t, a, m2, "DB-2", "Docs", "Fatal", t0)
	ingestCaseRun(t, a, m3, "DB-3", "Docs", "Warning", t0)
	if err := a.store.SetMachineTags(ctx, m1.ID, []string{"nas", "critical"}); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineTags(ctx, m2.ID, []string{"edge"}); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineTags(ctx, m3.ID, []string{"nas"}); err != nil {
		t.Fatal(err)
	}
	// Multiple statuses combine as OR.
	resp, page := a.get("/machines?status=success&status=failed")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Multi One") || !strings.Contains(string(page), "Multi Two") || strings.Contains(string(page), "Multi Three") {
		t.Fatalf("multi status filter = %d", resp.StatusCode)
	}
	// Comma-separated legacy-friendly form works too.
	resp, page = a.get("/machines?status=success,failed")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Multi Three") {
		t.Fatalf("comma status filter = %d", resp.StatusCode)
	}
	// Multiple tags combine as OR.
	resp, page = a.get("/machines?tag=nas&tag=edge")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Multi One") || !strings.Contains(string(page), "Multi Two") || !strings.Contains(string(page), "Multi Three") {
		t.Fatalf("multi tag filter = %d", resp.StatusCode)
	}
	resp, page = a.get("/machines?tag=nas")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Multi Two") || !strings.Contains(string(page), "Multi One") || !strings.Contains(string(page), "Multi Three") {
		t.Fatalf("single tag filter = %d", resp.StatusCode)
	}
}

func TestGroupNotificationRulesUIAndPrecedence(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, now, "group-machine", "Group Box")
	if err := a.store.SetMachineProfile(ctx, m.ID, "", "", "Office"); err != nil {
		t.Fatal(err)
	}
	resp, page := a.get("/machines?group=Office")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Group Box") {
		t.Fatalf("machines group filter = %d", resp.StatusCode)
	}
	resp, page = a.get("/machines?group=Missing")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Group Box") {
		t.Fatalf("machines group filter showed other group = %d", resp.StatusCode)
	}
	resp, page = a.get("/settings")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Office") || !strings.Contains(string(page), "Machine group notification defaults") {
		t.Fatalf("settings group rules missing: %d", resp.StatusCode)
	}
	resp, page = a.postForm("/settings/group-notifications", map[string][]string{
		"group_name": {"Office"}, "notify_level": {"warning"},
		"email_to": {"office@example.com"}, "ntfy_topic": {"office-topic"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Group notification settings saved") {
		t.Fatalf("save group rule: %d %.200s", resp.StatusCode, page)
	}
	rule, err := a.store.GetGroupNotifyRule(ctx, "Office")
	if err != nil || rule.NotifyLevel != NotifyWarning || rule.EmailTo != "office@example.com" || rule.NtfyTopic != "office-topic" {
		t.Fatalf("group rule = %+v err=%v", rule, err)
	}

	// Precedence: global -> group -> machine -> job; empty fields inherit.
	_ = a.store.SetSetting(ctx, "notify.default_level", "error")
	_ = a.store.SetSetting(ctx, "notify.email.to", "global@example.com")
	_ = a.store.SetSetting(ctx, "notify.ntfy.topic", "global-topic")
	target, err := a.store.ResolveNotifyTarget(ctx, m.ID, "DB-1")
	if err != nil || target.Level != NotifyWarning || target.EmailTo != "office@example.com" || target.NtfyTopic != "office-topic" {
		t.Fatalf("group target = %+v err=%v", target, err)
	}
	if err := a.store.SetMachineNotifyRule(ctx, MachineNotifyRule{MachineID: m.ID, NotifyLevel: NotifyError}, now); err != nil {
		t.Fatal(err)
	}
	target, _ = a.store.ResolveNotifyTarget(ctx, m.ID, "DB-1")
	if target.Level != NotifyError || target.EmailTo != "office@example.com" {
		t.Fatalf("machine override target = %+v", target)
	}
	if err := a.store.SetJobRule(ctx, JobRule{MachineID: m.ID, BackupID: "DB-1", NotifyMode: NotifyCritical, EmailTo: "job@example.com"}, now); err != nil {
		t.Fatal(err)
	}
	target, _ = a.store.ResolveNotifyTarget(ctx, m.ID, "DB-1")
	if target.Level != NotifyCritical || target.EmailTo != "job@example.com" || target.NtfyTopic != "office-topic" {
		t.Fatalf("job override target = %+v", target)
	}

	// A group rule cannot be saved for an unknown group.
	resp, page = a.postForm("/settings/group-notifications", map[string][]string{
		"group_name": {"Missing"}, "notify_level": {"warning"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "no longer exists") {
		t.Fatalf("unknown group rule accepted: %d %.200s", resp.StatusCode, page)
	}
}

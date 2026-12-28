package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestConfidentialProcessingMode(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	seedMachine(t, a.store, t0, "conf-machine", "Conf Box")
	cfg, err := a.store.CreateBackupConfig(ctx, BackupConfig{Name: "Before confidential", Status: ConfigSubmitted}, t0)
	if err != nil {
		t.Fatal(err)
	}
	resp, page := a.postForm("/settings/confidential", map[string][]string{"confidential_enabled": {"1"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Confidential processing setting saved") || !strings.Contains(string(page), "Enabled") {
		t.Fatalf("enable confidential: %d %.300s", resp.StatusCode, page)
	}
	if !a.app.boolSetting(ctx, "security.confidential") {
		t.Fatal("confidential setting not saved")
	}
	// Configuration pages and writes are blocked, and nav/tabs hide configs.
	resp, page = a.get("/configs")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(page), "Unavailable in confidential processing mode") {
		t.Fatalf("configs page in confidential = %d", resp.StatusCode)
	}
	resp, page = a.postForm("/configs", map[string][]string{"name": {"Blocked"}, "action": {"submit"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "unavailable while confidential processing mode is enabled") {
		t.Fatalf("config create in confidential = %d", resp.StatusCode)
	}
	if configs, _ := a.store.ListBackupConfigs(ctx, false); len(configs) != 1 {
		t.Fatalf("config created in confidential mode: %+v", configs)
	}
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "href=\"/configs\"") {
		t.Fatalf("configs nav/tab visible in confidential = %d", resp.StatusCode)
	}
	// Machine config/variable sections are hidden.
	m, _ := a.store.FindMachineByReportedID(ctx, "conf-machine")
	resp, page = a.get("/machines/" + m.ID)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Assigned backups") || strings.Contains(string(page), "Machine variables") {
		t.Fatalf("machine config panels visible in confidential = %d", resp.StatusCode)
	}
	// Link create cannot carry configs in confidential mode.
	resp, page = a.postForm("/links", map[string][]string{
		"label": {"Blocked configs"}, "expiry_hours": {"24"}, "max_uses": {"0"}, "requires_approval": {"0"},
		"config_ids": {itoa(cfg.ID)},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "unavailable while confidential processing mode is enabled") {
		t.Fatalf("link config in confidential = %d %.200s", resp.StatusCode, page)
	}
	// Daily summary settings/send are unavailable in confidential mode.
	resp, page = a.postForm("/settings/summary", map[string][]string{"summary_hour": {"8"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "unavailable while confidential processing mode is enabled") {
		t.Fatalf("summary save in confidential = %d", resp.StatusCode)
	}
	// Connected agents receive reducedreporting=true in updatesettings.
	resp, body := a.postForm("/links", map[string][]string{
		"label": {"Conf link"}, "expiry_hours": {"24"}, "max_uses": {"1"}, "requires_approval": {"0"},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create conf link: %d", resp.StatusCode)
	}
	token := linkTokenPattern.FindSubmatch(body)
	if token == nil {
		t.Fatal("link token missing")
	}
	resp, claim := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+string(token[1]), registerBody("conf-ws", "Conf WS"))
	if resp.StatusCode != http.StatusOK || claim.JWT == "" {
		t.Fatalf("register conf machine: %d %+v", resp.StatusCode, claim)
	}
	ws, controlID, control := a.connectAgent(t, claim)
	if control.Parameters["reducedreporting"] != "true" {
		t.Fatalf("reducedreporting not sent: %+v", control.Parameters)
	}
	ws.ackSettings(controlID, control, true, "")

	// Disabling restores configuration access.
	resp, page = a.postForm("/settings/confidential", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Confidential processing setting saved") {
		t.Fatalf("disable confidential = %d", resp.StatusCode)
	}
	resp, _ = a.get("/configs")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configs page after disable = %d", resp.StatusCode)
	}
}

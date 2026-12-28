package console

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"dupliconsole/internal/wsproto"
)

var generatedKeyPattern = regexp.MustCompile(`id="new-config-key"[^>]*value="([^"]+)"`)

func configFormValues(name, target, sources, action, encryption, passphrase string) map[string][]string {
	return map[string][]string{
		"name":              {name},
		"description":       {"Managed by console"},
		"target_url":        {target},
		"sources":           {sources},
		"filters":           {"- *.tmp\n+ /data/**"},
		"schedule_enabled":  {"1"},
		"schedule_time":     {"03:30"},
		"schedule_repeat":   {"1D"},
		"schedule_rule":     {"Mon,Tue,Wed,Thu,Fri"},
		"retention_mode":    {"older_than"},
		"retention_days":    {"30"},
		"advanced_settings": {"dblock-size=50MB"},
		"encryption":        {encryption},
		"passphrase":        {passphrase},
		"action":            {action},
	}
}

func TestBackupConfigTemplatesVariablesAndPush(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()

	// Saving an incomplete draft succeeds, stays hidden from the default list,
	// and is visible with the drafts toggle.
	resp, body := a.postForm("/configs", map[string][]string{
		"name": {"Hidden draft"}, "target_url": {""}, "sources": {""}, "action": {"draft"},
		"encryption": {"auto"}, "retention_mode": {"keep_all"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Backup configuration draft saved") {
		t.Fatalf("draft save failed: %d %.300s", resp.StatusCode, body)
	}
	configs, err := a.store.ListBackupConfigs(ctx, false)
	if err != nil || len(configs) != 1 || configs[0].Status != ConfigDraft || configs[0].Name != "Hidden draft" {
		t.Fatalf("draft config = %+v, err=%v", configs, err)
	}
	draftID := configs[0].ID
	resp, body = a.get("/configs")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "Hidden draft") {
		t.Fatalf("draft leaked into list: %d", resp.StatusCode)
	}
	resp, body = a.get("/configs?drafts=1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Hidden draft") {
		t.Fatalf("draft missing from drafts view: %d", resp.StatusCode)
	}
	resp, body = a.get("/configs/" + itoa(draftID))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Hidden draft") {
		t.Fatalf("draft edit page failed: %d", resp.StatusCode)
	}

	// Create the real configuration as a draft through the HTTP form.
	target := "s3://bucket/${var:bucket}/backups/${machinename}?access=${var:key}"
	sources := "/data/${var:folder}/"
	resp, body = a.postForm("/configs", configFormValues("Files on ${machinename}", target, sources, "draft", "auto", ""), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Backup configuration draft saved") {
		t.Fatalf("config draft failed: %d %.300s", resp.StatusCode, body)
	}
	configs, _ = a.store.ListBackupConfigs(ctx, false)
	var cfg BackupConfig
	for _, c := range configs {
		if c.Name == "Files on ${machinename}" {
			cfg = c
		}
	}
	if cfg.ID == 0 || cfg.Status != ConfigDraft {
		t.Fatalf("created config not found: %+v", configs)
	}
	if !strings.HasPrefix(cfg.TargetURL, encryptedPrefix) || strings.Contains(cfg.TargetURL, "s3://") {
		t.Fatal("target URL stored without encryption")
	}
	if !strings.HasPrefix(cfg.Settings, encryptedPrefix) || strings.Contains(cfg.Settings, "dblock-size") {
		t.Fatal("settings stored without encryption")
	}
	if cfg.Passphrase != "" {
		t.Fatal("auto passphrase should not be generated before submit")
	}

	// Submitting generates the key once, the page shows it once, and the stored
	// ciphertext decrypts to it.
	resp, body = a.postForm("/configs/"+itoa(cfg.ID), configFormValues("Files on ${machinename}", target, sources, "submit", "auto", ""), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Encryption key generated") {
		t.Fatalf("submit config failed: %d %.400s", resp.StatusCode, body)
	}
	match := generatedKeyPattern.FindSubmatch(body)
	if match == nil {
		t.Fatal("generated encryption key was not shown after submit")
	}
	generatedKey := string(match[1])
	cfg, err = a.store.GetBackupConfig(ctx, cfg.ID)
	if err != nil || cfg.Status != ConfigSubmitted || !cfg.AutoPassphrase {
		t.Fatalf("submitted config = %+v, err=%v", cfg, err)
	}
	if !strings.HasPrefix(cfg.Passphrase, encryptedPrefix) {
		t.Fatal("passphrase stored without encryption")
	}
	storedKey, err := decryptWithStore(ctx, a.store, cfg.Passphrase)
	if err != nil || storedKey != generatedKey {
		t.Fatalf("stored passphrase does not match revealed key: %q %v", storedKey, err)
	}
	// Reloading the list or edit page never reveals the generated key again.
	resp, body = a.get("/configs")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), generatedKey) {
		t.Fatal("generated key leaked on configs page reload")
	}
	resp, body = a.get("/configs/" + itoa(cfg.ID))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), generatedKey) {
		t.Fatal("generated key leaked on config edit page")
	}
	settingsRaw, err := decryptWithStore(ctx, a.store, cfg.Settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--keep-time", "30D", "--dblock-size", "50MB"} {
		if !strings.Contains(settingsRaw, want) {
			t.Fatalf("stored settings missing %q: %s", want, settingsRaw)
		}
	}

	// A connection link can carry the submitted configuration, and machines
	// enrolled with it receive the assignment.
	resp, body = a.postForm("/links", map[string][]string{
		"label": {"Config rollout"}, "expiry_hours": {"24"}, "max_uses": {"0"},
		"requires_approval": {"0"}, "config_ids": {itoa(cfg.ID)},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Registration link ready") {
		t.Fatalf("create link with config failed: %d %.300s", resp.StatusCode, body)
	}
	linkMatch := linkTokenPattern.FindSubmatch(body)
	if linkMatch == nil {
		t.Fatal("link token not shown")
	}
	token := string(linkMatch[1])
	tokens, _ := a.store.ListEnrollmentTokens(ctx)
	var limeLink EnrollmentToken
	for _, tok := range tokens {
		if tok.Label == "Config rollout" {
			limeLink = tok
		}
	}
	if ids, _ := a.store.LinkConfigIDs(ctx, limeLink.ID); len(ids) != 1 || ids[0] != cfg.ID {
		t.Fatalf("link configs = %v", ids)
	}
	resp, reg := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody("cfg-machine", "Cfg Machine"))
	if resp.StatusCode != http.StatusOK || reg.JWT == "" {
		t.Fatalf("enroll with config link failed: %d %+v", resp.StatusCode, reg)
	}
	m, err := a.store.FindMachineByReportedID(ctx, "cfg-machine")
	if err != nil {
		t.Fatal(err)
	}
	if ids, _ := a.store.MachineConfigIDs(ctx, m.ID); len(ids) != 1 || ids[0] != cfg.ID {
		t.Fatalf("machine configs after enrollment = %v", ids)
	}

	// Missing variables hold the configuration back for this machine.
	params, err := BuildBackupConfigParams(ctx, a.store, m, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := params["backupconfig:"+itoa(cfg.ID)]; ok {
		t.Fatal("configuration with missing variables should be held back")
	}
	if _, err := a.store.GetConfigPush(ctx, m.ID, cfg.ID); err == nil {
		t.Fatal("held-back configuration should not record a push")
	}

	// Setting the variables renders the payload for this machine.
	resp, body = a.postForm("/machines/"+m.ID+"/variables", map[string][]string{
		"name": {"bucket"}, "value": {"acme-data"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Machine variable saved") {
		t.Fatalf("save plain variable failed: %d %.300s", resp.StatusCode, body)
	}
	resp, body = a.postForm("/machines/"+m.ID+"/variables", map[string][]string{
		"name": {"key"}, "value": {"secret/value"}, "secret": {"1"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Machine variable saved") {
		t.Fatalf("save secret variable failed: %d %.300s", resp.StatusCode, body)
	}
	// Secret variables are never rendered back to the page.
	if strings.Contains(string(body), "secret/value") {
		t.Fatal("secret variable value leaked into machine page")
	}
	if !strings.Contains(string(body), "${var:key}") || !strings.Contains(string(body), "Secret") {
		t.Fatal("secret variable row missing from machine page")
	}
	v, err := a.store.GetMachineVariable(ctx, m.ID, "key")
	if err != nil || !v.Secret || !strings.HasPrefix(v.Value, encryptedPrefix) || strings.Contains(v.Value, "secret/value") {
		t.Fatalf("stored secret variable = %+v, err=%v", v, err)
	}
	// Last missing variable completes the configuration.
	a.postForm("/machines/"+m.ID+"/variables", map[string][]string{
		"name": {"folder"}, "value": {"My Folder"},
	}, true)
	params, err = BuildBackupConfigParams(ctx, a.store, m, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	payload, ok := params["backupconfig:"+itoa(cfg.ID)]
	if !ok || payload == "" {
		t.Fatalf("configuration was not rendered after variables were set: %v", params)
	}
	var structure struct {
		Backup struct {
			Name      string   `json:"Name"`
			TargetURL string   `json:"TargetURL"`
			Sources   []string `json:"Sources"`
			Settings  []struct {
				Name  string `json:"Name"`
				Value string `json:"Value"`
			} `json:"Settings"`
			Filters []struct {
				Include    bool   `json:"Include"`
				Expression string `json:"Expression"`
			} `json:"Filters"`
		} `json:"Backup"`
		Schedule *struct {
			Time   string `json:"Time"`
			Repeat string `json:"Repeat"`
			Rule   string `json:"Rule"`
		} `json:"Schedule"`
	}
	if err := json.Unmarshal([]byte(payload), &structure); err != nil {
		t.Fatalf("rendered payload is not JSON: %v\n%s", err, payload)
	}
	if structure.Backup.Name != "Files on Cfg Machine" {
		t.Fatalf("rendered name = %q", structure.Backup.Name)
	}
	wantTarget := "s3://bucket/acme-data/backups/Cfg%20Machine?access=secret%2Fvalue"
	if structure.Backup.TargetURL != wantTarget {
		t.Fatalf("rendered target = %q, want %q", structure.Backup.TargetURL, wantTarget)
	}
	if len(structure.Backup.Sources) != 1 || structure.Backup.Sources[0] != "/data/My Folder/" {
		t.Fatalf("rendered sources = %#v", structure.Backup.Sources)
	}
	if len(structure.Backup.Filters) != 2 || structure.Backup.Filters[0].Include || structure.Backup.Filters[0].Expression != "*.tmp" || !structure.Backup.Filters[1].Include {
		t.Fatalf("rendered filters = %#v", structure.Backup.Filters)
	}
	settingValues := map[string]string{}
	for _, s := range structure.Backup.Settings {
		settingValues[s.Name] = s.Value
	}
	if settingValues["passphrase"] != generatedKey || settingValues["encryption-module"] != "aes" {
		t.Fatalf("rendered encryption settings = %#v", settingValues)
	}
	if settingValues["--keep-time"] != "30D" || settingValues["--dblock-size"] != "50MB" {
		t.Fatalf("rendered options = %#v", settingValues)
	}
	if structure.Schedule == nil || !strings.HasSuffix(structure.Schedule.Time, "T03:30:00") {
		t.Fatalf("rendered schedule = %#v", structure.Schedule)
	}
	if structure.Schedule.Repeat != "1D" || structure.Schedule.Rule != "Mon,Tue,Wed,Thu,Fri" {
		t.Fatalf("rendered schedule = %#v", structure.Schedule)
	}
	if push, err := a.store.GetConfigPush(ctx, m.ID, cfg.ID); err != nil || !strings.HasPrefix(push, encryptedPrefix) {
		t.Fatalf("push record not encrypted: %q %v", push, err)
	}

	// A secret variable in a source path holds back a change while preserving
	// the last successfully pushed payload.
	resp, body = a.postForm("/configs/"+itoa(cfg.ID), configFormValues("Files on ${machinename}", target, "/data/${var:key}/", "save", "auto", ""), true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update config with secret placement failed: %d %.200s", resp.StatusCode, body)
	}
	params, err = BuildBackupConfigParams(ctx, a.store, m, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if params["backupconfig:"+itoa(cfg.ID)] != payload {
		t.Fatal("held-back update must preserve the previously pushed payload")
	}
	// Restore a valid source path and confirm the payload changes again.
	a.postForm("/configs/"+itoa(cfg.ID), configFormValues("Files on ${machinename}", target, sources, "save", "auto", ""), true)
	params, _ = BuildBackupConfigParams(ctx, a.store, m, time.Now().UTC())
	if params["backupconfig:"+itoa(cfg.ID)] != payload {
		t.Fatal("restored source path did not render the original payload again")
	}

	// Encryption cannot be changed on a submitted configuration.
	a.postForm("/configs/"+itoa(cfg.ID), configFormValues("Files on ${machinename}", target, sources, "save", "manual", "attacker-key"), true)
	after, _ := a.store.GetBackupConfig(ctx, cfg.ID)
	afterKey, _ := decryptWithStore(ctx, a.store, after.Passphrase)
	if !after.AutoPassphrase || afterKey != generatedKey {
		t.Fatalf("submitted encryption changed: auto=%v key=%q", after.AutoPassphrase, afterKey)
	}

	// Archiving is blocked while assigned or on an active link.
	resp, body = a.postForm("/configs/"+itoa(cfg.ID)+"/archive", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "still assigned") {
		t.Fatalf("archive while in use should be rejected: %d %.300s", resp.StatusCode, body)
	}
	// Unassign from the machine; an active link still blocks archiving.
	resp, body = a.postForm("/machines/"+m.ID+"/configs", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Assigned backups saved") {
		t.Fatalf("clear machine assignments failed: %d %.300s", resp.StatusCode, body)
	}
	if ids, _ := a.store.MachineConfigIDs(ctx, m.ID); len(ids) != 0 {
		t.Fatalf("machine assignments after clear = %v", ids)
	}
	params, _ = BuildBackupConfigParams(ctx, a.store, m, time.Now().UTC())
	if _, ok := params["backupconfig:"+itoa(cfg.ID)]; ok {
		t.Fatal("unassigned configuration still present in params")
	}
	a.postForm("/configs/"+itoa(cfg.ID)+"/archive", nil, true)
	if archived, _ := a.store.GetBackupConfig(ctx, cfg.ID); archived.Status == ConfigArchived {
		t.Fatal("active link should still block archiving")
	}
	// Revoking the link allows archiving.
	a.postForm("/links/"+itoa(limeLink.ID)+"/revoke", nil, true)
	resp, body = a.postForm("/configs/"+itoa(cfg.ID)+"/archive", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Backup configuration archived") {
		t.Fatalf("archive after cleanup failed: %d %.300s", resp.StatusCode, body)
	}
	if archived, _ := a.store.GetBackupConfig(ctx, cfg.ID); archived.Status != ConfigArchived {
		t.Fatalf("config status = %q", archived.Status)
	}
	// The archived configuration is no longer editable.
	resp, _ = a.get("/configs/" + itoa(cfg.ID))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("archived config edit = %d, want 404", resp.StatusCode)
	}
}

func TestConnectedMachineReceivesBackupConfigUpdates(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()

	// Submit a configuration that depends on a non-secret machine variable.
	resp, body := a.postForm("/configs", configFormValues(
		"Hub config on ${machinename}", "s3://bucket/${machinename}", "/data/${var:folder}/", "submit", "auto", "",
	), true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create config: %d %.200s", resp.StatusCode, body)
	}
	configs, _ := a.store.ListBackupConfigs(ctx, false)
	if len(configs) != 1 || configs[0].Status != ConfigSubmitted {
		t.Fatalf("configs = %+v", configs)
	}
	cfg := configs[0]

	// A link carries the config to a newly registered machine.
	resp, body = a.postForm("/links", map[string][]string{
		"label": {"Hub rollout"}, "expiry_hours": {"24"}, "max_uses": {"0"},
		"requires_approval": {"0"}, "config_ids": {itoa(cfg.ID)},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create link: %d", resp.StatusCode)
	}
	m := linkTokenPattern.FindSubmatch(body)
	if m == nil {
		t.Fatal("link token missing")
	}
	resp, claim := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+string(m[1]), registerBody("hub-machine", "Hub Machine"))
	if resp.StatusCode != http.StatusOK || claim.JWT == "" {
		t.Fatalf("register machine: %d %+v", resp.StatusCode, claim)
	}
	ws, controlID, control := a.connectAgent(t, claim)
	key := "backupconfig:" + itoa(cfg.ID)
	if _, present := control.Parameters[key]; present {
		t.Fatal("configuration with a missing variable must be held back from updatesettings")
	}
	ws.ackSettings(controlID, control, true, "")

	machine, err := a.store.FindMachineByReportedID(ctx, "hub-machine")
	if err != nil {
		t.Fatal(err)
	}
	// Saving the missing variable triggers a live settings push with the payload.
	resp, body = a.postForm("/machines/"+machine.ID+"/variables", map[string][]string{
		"name": {"folder"}, "value": {"Documents"},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save variable: %d %.200s", resp.StatusCode, body)
	}
	env := ws.mustRead()
	if env.Type != wsproto.TypeControl {
		t.Fatalf("expected pushed settings control, got %+v", env)
	}
	var pushed wsproto.ControlRequest
	if err := env.PayloadJSON(&pushed); err != nil || pushed.Command != wsproto.CommandUpdateSettings {
		t.Fatalf("pushed control = %+v err=%v", pushed, err)
	}
	payload, ok := pushed.Parameters[key]
	if !ok || !strings.Contains(payload, "/data/Documents/") || !strings.Contains(payload, "Hub config on Hub Machine") {
		t.Fatalf("pushed backup config payload missing or unrendered: %q", payload)
	}
	ws.ackSettings(env.MessageID, pushed, true, "")
	ws.ping("config-push-ping")

	// Unassigning the configuration removes the key on the next push so the
	// agent's full-replacement updatesettings drops the backup.
	resp, body = a.postForm("/machines/"+machine.ID+"/configs", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unassign configs: %d %.200s", resp.StatusCode, body)
	}
	env = ws.mustRead()
	if env.Type != wsproto.TypeControl {
		t.Fatalf("expected removal settings push, got %+v", env)
	}
	pushed = wsproto.ControlRequest{}
	if err := env.PayloadJSON(&pushed); err != nil || pushed.Command != wsproto.CommandUpdateSettings {
		t.Fatalf("removal control = %+v err=%v", pushed, err)
	}
	if _, present := pushed.Parameters[key]; present {
		t.Fatalf("unassigned config still in updatesettings: %+v", pushed.Parameters)
	}
}

func TestLinkConfigsEditAndManualEncryption(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()

	// Manual encryption key is required, stored encrypted, and preserved when
	// editing a draft leaves the field blank.
	resp, body := a.postForm("/configs", configFormValues("Manual docs", "file:///backups/manual", "/data/docs/", "draft", "manual", ""), true)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(body), "manual encryption requires an encryption key") {
		t.Fatalf("manual draft without key = %d %.200s", resp.StatusCode, body)
	}
	resp, body = a.postForm("/configs", configFormValues("Manual docs", "file:///backups/manual", "/data/docs/", "submit", "manual", "manual-secret"), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Backup configuration submitted") {
		t.Fatalf("manual submit failed: %d %.300s", resp.StatusCode, body)
	}
	configs, _ := a.store.ListBackupConfigs(ctx, false)
	var cfg BackupConfig
	for _, c := range configs {
		if c.Name == "Manual docs" {
			cfg = c
		}
	}
	if cfg.Status != ConfigSubmitted || cfg.AutoPassphrase {
		t.Fatalf("manual config = %+v", cfg)
	}
	key, _ := decryptWithStore(ctx, a.store, cfg.Passphrase)
	if key != "manual-secret" {
		t.Fatalf("manual key = %q", key)
	}
	// Editing without a key keeps the original.
	resp, body = a.postForm("/configs/"+itoa(cfg.ID), configFormValues("Manual docs updated", "file:///backups/manual", "/data/docs/", "save", "manual", ""), true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manual update failed: %d %.200s", resp.StatusCode, body)
	}
	updated, _ := a.store.GetBackupConfig(ctx, cfg.ID)
	key, _ = decryptWithStore(ctx, a.store, updated.Passphrase)
	if key != "manual-secret" || updated.Name != "Manual docs updated" {
		t.Fatalf("manual key changed on edit: %q name=%q", key, updated.Name)
	}

	// Drafts cannot be assigned to a link; submitted ones can be added later.
	resp, body = a.postForm("/links", map[string][]string{
		"label": {"No configs yet"}, "expiry_hours": {"24"}, "max_uses": {"0"}, "requires_approval": {"0"},
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create plain link failed: %d", resp.StatusCode)
	}
	tokens, _ := a.store.ListEnrollmentTokens(ctx)
	var link EnrollmentToken
	for _, tok := range tokens {
		if tok.Label == "No configs yet" {
			link = tok
		}
	}
	resp, body = a.postForm("/links/"+itoa(link.ID)+"/configs", map[string][]string{
		"config_ids": {itoa(cfg.ID)},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Registration link configurations saved") {
		t.Fatalf("edit link configs failed: %d %.300s", resp.StatusCode, body)
	}
	if ids, _ := a.store.LinkConfigIDs(ctx, link.ID); len(ids) != 1 || ids[0] != cfg.ID {
		t.Fatalf("link configs after edit = %v", ids)
	}
	if resp, body := a.get("/links"); resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Manual docs updated") {
		t.Fatalf("links page missing config name: %d", resp.StatusCode)
	}
	// Adding a draft config id is rejected.
	draft, _ := a.store.CreateBackupConfig(ctx, BackupConfig{Name: "Draft only", Status: ConfigDraft}, time.Now().UTC())
	resp, body = a.postForm("/links/"+itoa(link.ID)+"/configs", map[string][]string{
		"config_ids": {itoa(draft.ID)},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Only submitted backup configurations") {
		t.Fatalf("draft link assignment should be rejected: %d %.300s", resp.StatusCode, body)
	}
	if ids, _ := a.store.LinkConfigIDs(ctx, link.ID); len(ids) != 1 || ids[0] != cfg.ID {
		t.Fatalf("rejected link configs changed state: %v", ids)
	}
}

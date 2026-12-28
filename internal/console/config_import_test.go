package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"
)

func postConfigImport(t *testing.T, a *testApp, filename string, content []byte) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", a.csrf)
	part, _ := mw.CreateFormFile("config_file", filename)
	_, _ = part.Write(content)
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, a.url("/configs/import"), &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, body
}

func TestImportDuplicatiConfigFile(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	resp, page := a.get("/configs")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), `action="`+a.baseURL+`/configs/import"`) || !strings.Contains(string(page), `accept=".cfg,.json"`) {
		t.Fatalf("configs page missing import form: %d", resp.StatusCode)
	}
	content := []byte(`{
	  "CreatedByVersion": "2.4.1.2",
	  "Schedule": {
	    "ID": 3,
	    "Time": "2026-01-02T03:30:00Z",
	    "Repeat": "1D",
	    "LastRun": "0001-01-01T00:00:00",
	    "Rule": "AllowedWeekDays=Monday,Friday"
	  },
	  "Backup": {
	    "ID": "5",
	    "Name": "Imported nightly",
	    "Description": "Imported from Duplicati",
	    "TargetURL": "s3://bucket/path?auth-password=secret",
	    "Sources": ["/data/docs", "/etc"],
	    "Settings": [
	      {"Name": "passphrase", "Value": "imported-key"},
	      {"Name": "encryption-module", "Value": "aes"},
	      {"Name": "blocksize", "Value": "1MB"},
	      {"Name": "keep-time", "Value": "30D"},
	      {"Name": "auto-verify", "Value": true}
	    ],
	    "Filters": [
	      {"Order": 2, "Include": false, "Expression": "*.tmp"},
	      {"Order": 1, "Include": true, "Expression": "/data/**"}
	    ],
	    "Metadata": {}
	  },
	  "DisplayNames": {}
	}`)
	resp, body := postConfigImport(t, a, "nightly.cfg", content)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Backup configuration imported as a draft") {
		t.Fatalf("import response = %d %.400s", resp.StatusCode, body)
	}
	if resp.Request.URL.Path != "/configs/1" || resp.Request.URL.Query().Get("ok") != "config_imported" {
		t.Fatalf("import redirect = %s", resp.Request.URL.String())
	}
	if strings.Contains(string(body), "imported-key") {
		t.Fatal("imported passphrase leaked into the edit page")
	}
	if !strings.Contains(string(body), "Imported nightly") || !strings.Contains(string(body), `name="retention_days" min="1" max="36500" value="30"`) {
		t.Fatalf("imported fields missing from edit page: %.500s", body)
	}

	configs, err := a.store.ListBackupConfigs(ctx, true)
	if err != nil || len(configs) != 1 {
		t.Fatalf("configs = %+v, err=%v", configs, err)
	}
	cfg := configs[0]
	if cfg.Status != ConfigDraft || cfg.Name != "Imported nightly" || cfg.Description != "Imported from Duplicati" {
		t.Fatalf("imported config = %+v", cfg)
	}
	if cfg.AutoPassphrase {
		t.Fatal("imported config with a passphrase should use manual encryption")
	}
	if !strings.HasPrefix(cfg.TargetURL, encryptedPrefix) || strings.Contains(cfg.TargetURL, "s3://") {
		t.Fatal("imported target stored without encryption")
	}
	if !strings.HasPrefix(cfg.Settings, encryptedPrefix) || strings.Contains(cfg.Settings, "blocksize") {
		t.Fatal("imported settings stored without encryption")
	}
	if !strings.HasPrefix(cfg.Passphrase, encryptedPrefix) || strings.Contains(cfg.Passphrase, "imported-key") {
		t.Fatal("imported passphrase stored without encryption")
	}
	if key, err := decryptWithStore(ctx, a.store, cfg.Passphrase); err != nil || key != "imported-key" {
		t.Fatalf("imported passphrase = %q, err=%v", key, err)
	}
	settingsRaw, err := decryptWithStore(ctx, a.store, cfg.Settings)
	if err != nil {
		t.Fatal(err)
	}
	var settings []backupConfigSetting
	if err := json.Unmarshal([]byte(settingsRaw), &settings); err != nil {
		t.Fatal(err)
	}
	gotSettings := map[string]string{}
	for _, s := range settings {
		gotSettings[s.Name] = s.Value
	}
	if gotSettings["--blocksize"] != "1MB" || gotSettings["--keep-time"] != "30D" || gotSettings["--auto-verify"] != "true" {
		t.Fatalf("imported settings = %#v", gotSettings)
	}
	if _, ok := gotSettings["--passphrase"]; ok {
		t.Fatalf("passphrase stored as an advanced option: %#v", gotSettings)
	}
	if len(cfg.Sources) != 2 || cfg.Sources[0] != "/data/docs" || cfg.Sources[1] != "/etc" {
		t.Fatalf("imported sources = %#v", cfg.Sources)
	}
	if len(cfg.Filters) != 2 || !cfg.Filters[0].Include || cfg.Filters[0].Expression != "/data/**" || cfg.Filters[1].Include || cfg.Filters[1].Expression != "*.tmp" {
		t.Fatalf("imported filters = %#v", cfg.Filters)
	}
	if cfg.ScheduleTime != "03:30" || cfg.ScheduleRepeat != "1D" || cfg.ScheduleRule != "Mon,Fri" {
		t.Fatalf("imported schedule = %q %q %q", cfg.ScheduleTime, cfg.ScheduleRepeat, cfg.ScheduleRule)
	}

	machine := seedMachine(t, a.store, time.Now().UTC(), "import-machine", "Import Machine")
	payload, missing, err := RenderBackupConfig(ctx, a.store, cfg, machine)
	if err != nil || len(missing) != 0 {
		t.Fatalf("render imported config err=%v missing=%v", err, missing)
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
		} `json:"Backup"`
	}
	if err := json.Unmarshal([]byte(payload), &structure); err != nil {
		t.Fatalf("imported payload is not JSON: %v", err)
	}
	rendered := map[string]string{}
	for _, s := range structure.Backup.Settings {
		rendered[s.Name] = s.Value
	}
	if structure.Backup.Name != "Imported nightly" || structure.Backup.TargetURL != "s3://bucket/path?auth-password=secret" {
		t.Fatalf("rendered imported backup = %+v", structure.Backup)
	}
	if rendered["passphrase"] != "imported-key" || rendered["encryption-module"] != "aes" || rendered["--blocksize"] != "1MB" {
		t.Fatalf("rendered imported settings = %#v", rendered)
	}
}

func TestImportConfigRejectsInvalidEncryptedOversizedAndConfidential(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	valid := []byte(`{"Backup":{"Name":"Valid import","TargetURL":"file:///backups/import","Sources":["/data"],"Settings":[],"Filters":[]}}`)

	for _, tc := range []struct {
		name     string
		filename string
		content  []byte
		want     string
	}{
		{"invalid", "broken.cfg", []byte("not json"), "not a valid Duplicati configuration export"},
		{"encrypted", "nightly.cfg", []byte("AES\x00encrypted"), "Encrypted Duplicati configuration files are not supported"},
		{"oversized", "huge.cfg", bytes.Repeat([]byte(" "), maxConfigImportBytes+1), "too large to import"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := postConfigImport(t, a, tc.filename, tc.content)
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), tc.want) {
				t.Fatalf("rejected import = %d %.400s", resp.StatusCode, body)
			}
		})
	}
	if configs, _ := a.store.ListBackupConfigs(ctx, true); len(configs) != 0 {
		t.Fatalf("rejected imports created configs: %+v", configs)
	}

	if err := a.store.SetSetting(ctx, "security.confidential", boolText(true)); err != nil {
		t.Fatal(err)
	}
	resp, body := postConfigImport(t, a, "valid.cfg", valid)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "unavailable while confidential processing mode is enabled") {
		t.Fatalf("confidential import = %d %.300s", resp.StatusCode, body)
	}
	if configs, _ := a.store.ListBackupConfigs(ctx, true); len(configs) != 0 {
		t.Fatalf("confidential import created configs: %+v", configs)
	}
	if err := a.store.SetSetting(ctx, "security.confidential", boolText(false)); err != nil {
		t.Fatal(err)
	}

	// A plain export without a passphrase imports as a draft using auto encryption.
	resp, body = postConfigImport(t, a, "plain.cfg", valid)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Backup configuration imported as a draft") {
		t.Fatalf("plain import = %d %.400s", resp.StatusCode, body)
	}
	configs, _ := a.store.ListBackupConfigs(ctx, true)
	if len(configs) != 1 || configs[0].Status != ConfigDraft || !configs[0].AutoPassphrase || configs[0].Passphrase != "" {
		t.Fatalf("plain import config = %+v", configs)
	}
}

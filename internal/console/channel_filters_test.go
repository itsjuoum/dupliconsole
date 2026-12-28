package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNotificationChannelFilters(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	ma := seedMachine(t, a.store, t0, "filter-a", "Filter Alpha")
	mb := seedMachine(t, a.store, t0, "filter-b", "Filter Beta")
	if err := a.store.SetMachineTags(ctx, ma.ID, []string{"prod", "nightly"}); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineTags(ctx, mb.ID, []string{"dev"}); err != nil {
		t.Fatal(err)
	}
	var webhookID int64
	saveFilters := func(filters map[string]string) {
		t.Helper()
		form := map[string][]string{
			"webhook_name": {"Filtered webhook"}, "webhook_preset": {"generic"}, "webhook_enabled": {"1"},
			"webhook_filter_machines": {filters["filter_machines_webhook"]},
			"webhook_filter_backups":  {filters["filter_backups_webhook"]},
			"webhook_filter_tags":     {filters["filter_tags_webhook"]},
		}
		path := "/settings/webhooks"
		if webhookID == 0 {
			form["webhook_url"] = []string{"https://hooks.example.test/notify"}
		} else {
			path = "/settings/webhooks/" + itoa(webhookID)
		}
		resp, page := a.postForm(path, form, true)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Webhook saved") {
			t.Fatalf("save filters: %d %.300s", resp.StatusCode, page)
		}
		if webhookID == 0 {
			list, err := a.store.ListWebhooks(ctx)
			if err != nil || len(list) != 1 {
				t.Fatalf("created webhook = %+v err=%v", list, err)
			}
			webhookID = list[0].ID
		}
	}
	saveFilters(map[string]string{
		"filter_machines_webhook": "Filter Alpha, filter-a",
		"filter_backups_webhook":  "Docs",
		"filter_tags_webhook":     "prod",
	})
	wh, err := a.store.GetWebhook(ctx, webhookID)
	if err != nil {
		t.Fatal(err)
	}
	if wh.FilterMachines != "Filter Alpha, filter-a" || wh.FilterBackups != "Docs" || wh.FilterTags != "prod" {
		t.Fatalf("saved webhook filter = %+v", wh)
	}
	resp, settingsPage := a.get("/settings")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(settingsPage), "Channel filters") || !strings.Contains(string(settingsPage), "Filter Alpha, filter-a") {
		t.Fatalf("settings page filters = %d", resp.StatusCode)
	}

	srv := &Server{store: a.store, log: testLogger(), hub: a.app.hub, cfg: a.app.cfg}
	raise := func(fp, machineID, backupID, backupName string, at time.Time) Alert {
		t.Helper()
		alert, _, err := a.store.RaiseAlert(ctx, Alert{
			Fingerprint: fp, Kind: "backup_failed", Severity: "error", MachineID: machineID,
			BackupID: backupID, BackupName: backupName, RunID: fp + ":run", Title: "Backup failed: " + backupName,
		}, at)
		if err != nil {
			t.Fatal(err)
		}
		return alert
	}
	deliveryAlertIDs := func(event string) map[int64]bool {
		t.Helper()
		items, err := a.store.ListDeliveries(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		out := map[int64]bool{}
		for _, d := range items {
			if d.Event == event {
				out[d.AlertID] = true
			}
		}
		return out
	}

	// Every non-empty filter dimension must match: machine name/id, backup name/id and machine tag.
	match := raise("filter:match", ma.ID, "DB-1", "Docs", t0.Add(time.Minute))
	wrongBackup := raise("filter:wrong-backup", ma.ID, "DB-2", "Photos", t0.Add(2*time.Minute))
	wrongMachine := raise("filter:wrong-machine", mb.ID, "DB-1", "Docs", t0.Add(3*time.Minute))
	srv.syncAlertNotifications(ctx, t0.Add(4*time.Minute))
	ids := deliveryAlertIDs("alert")
	if !ids[match.ID] || ids[wrongBackup.ID] || ids[wrongMachine.ID] {
		t.Fatalf("filtered report deliveries = %#v (match=%d wrongBackup=%d wrongMachine=%d)", ids, match.ID, wrongBackup.ID, wrongMachine.ID)
	}

	// A tag-only filter still applies to machines.
	saveFilters(map[string]string{"filter_tags_webhook": "dev"})
	prodAlert := raise("filter:prod-tag", ma.ID, "DB-1", "Docs", t0.Add(5*time.Minute))
	devAlert := raise("filter:dev-tag", mb.ID, "DB-1", "Docs", t0.Add(6*time.Minute))
	srv.syncAlertNotifications(ctx, t0.Add(7*time.Minute))
	ids = deliveryAlertIDs("alert")
	if ids[prodAlert.ID] || !ids[devAlert.ID] {
		t.Fatalf("tag-filtered deliveries = %#v (prod=%d dev=%d)", ids, prodAlert.ID, devAlert.ID)
	}

	// Alert case event deliveries use the same channel filters and keep sourceId.
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	saveFilters(map[string]string{"filter_machines_webhook": "Filter Alpha", "filter_backups_webhook": "New"})
	raise("filter:case-match", ma.ID, "DB-9", "New", t0.Add(8*time.Minute))
	raise("filter:case-mismatch", mb.ID, "DB-9", "New", t0.Add(9*time.Minute))
	srv.syncCaseEventNotifications(ctx, t0.Add(10*time.Minute))
	items, _ := a.store.ListDeliveries(ctx, 100)
	var opened []AlertDelivery
	for _, d := range items {
		if d.Event == "alert.opened" {
			opened = append(opened, d)
		}
	}
	if len(opened) != 1 || opened[0].MachineID != ma.ID || opened[0].BackupID != "DB-9" ||
		opened[0].SourceID != "filter:case-match:run" || opened[0].SourceEventKey != "backupreport.received.failed" {
		t.Fatalf("filtered case event deliveries = %+v", opened)
	}
}

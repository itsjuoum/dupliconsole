package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAdminUIPagesUseSearchableFlowAndDistinctNavIcons(t *testing.T) {
	layout, err := webFS.ReadFile("web/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`{{template "icon-organizations"}}<span>{{.T "nav.organizations"}}</span>`,
		`{{template "icon-users"}}<span>{{.T "nav.users"}}</span>`,
		`{{template "icon-teams"}}<span>{{.T "nav.teams"}}</span>`,
	} {
		if !strings.Contains(string(layout), want) {
			t.Fatalf("layout missing distinct nav icon mapping: %s", want)
		}
	}

	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	m := seedMachine(t, a.store, now, "ui-pages", "UI NAS")
	if err := a.store.SetMachineProfile(ctx, m.ID, "", "", "Office"); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(completionPayload("ui-pages", "UI NAS", "DB-1", "Docs", "Success", now))
	if _, _, err := a.store.IngestCompletion(ctx, m.ID, body, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.CreateTeam(ctx, "Night shift", now); err != nil {
		t.Fatal(err)
	}

	checks := []struct {
		path string
		want []string
	}{
		{"/organizations", []string{`data-picker`, `name="parent_id"`, `Organization hierarchy`, `class="org-row"`}},
		{"/users", []string{
			`Add user`, `Invite user`, `action-drawer`, `manage-row`, `data-picker data-multiple`,
			`name="groups"`, `name="machines"`, `name="backups"`, `name="teams"`, `data-picker-search`,
		}},
		{"/teams", []string{`data-picker data-multiple`, `name="members"`, `Shared machine access`, `manage-row`}},
		{"/settings", []string{`class="settings-layout"`, `class="settings-nav"`, `href="#notifications"`, `id="retention"`, `id="database"`}},
	}
	for _, check := range checks {
		resp, page := a.get(check.path)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s = %d", check.path, resp.StatusCode)
		}
		for _, want := range check.want {
			if !strings.Contains(string(page), want) {
				t.Fatalf("%s missing %q", check.path, want)
			}
		}
	}

	js, err := webFS.ReadFile("web/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), "function initPickers()") || !strings.Contains(string(js), "initPickers();") {
		t.Fatal("searchable picker JavaScript is not initialized")
	}
}

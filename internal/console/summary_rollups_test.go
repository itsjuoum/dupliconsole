package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDailySummarySubOrganizationRollups(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	createOrgViaUI(t, a, "Customer A", DefaultOrganizationID)
	customer := orgByParentAndName(t, a, DefaultOrganizationID, "Customer A")
	createOrgViaUI(t, a, "Site A1", customer.ID)
	site := orgByParentAndName(t, a, customer.ID, "Site A1")

	rootMachine := seedMachine(t, a.store, now.Add(-4*time.Hour), "summary-root", "Root NAS")
	customerMachine := seedMachine(t, a.store, now.Add(-4*time.Hour), "summary-customer", "Customer NAS")
	siteMachine := seedMachine(t, a.store, now.Add(-4*time.Hour), "summary-site", "Site NAS")
	if err := a.store.SetMachineOrganization(ctx, customerMachine.ID, customer.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineOrganization(ctx, siteMachine.ID, site.ID); err != nil {
		t.Fatal(err)
	}
	ingestCaseRun(t, a, rootMachine, "DB-0", "Root Docs", "Success", now.Add(-3*time.Hour))
	ingestCaseRun(t, a, customerMachine, "DB-1", "Customer Docs", "Fatal", now.Add(-2*time.Hour))
	ingestCaseRun(t, a, siteMachine, "DB-2", "Site Docs", "Success", now.Add(-time.Hour))

	saveSummary := func(values map[string][]string) (*http.Response, []byte) {
		t.Helper()
		form := map[string][]string{
			"summary_enabled": {"0"}, "summary_hour": {"8"}, "summary_recipients": {"ops@example.com"},
			"summary_subject": {"{{organization}}|{{organizationId}}|{{organizationCount}}"},
			"summary_body":    {"machines={{machines}} jobs={{jobs}} runs={{runs24}} failed={{failed24}} open={{openAlerts}}\n{{suborganizationRollups}}"},
		}
		for k, v := range values {
			form[k] = v
		}
		return a.postForm("/settings/summary", form, true)
	}

	resp, page := saveSummary(map[string][]string{"summary_organization": {customer.ID}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Daily summary settings saved") {
		t.Fatalf("save summary scope = %d %.300s", resp.StatusCode, page)
	}
	resp, page = a.get("/settings")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Daily summary email") || !strings.Contains(string(page), "Customer A") || !strings.Contains(string(page), "Site A1") {
		t.Fatalf("settings summary org select = %d", resp.StatusCode)
	}
	subject, body, _, err := a.app.buildDailySummaryMessage(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if subject != "Customer A|"+customer.ID+"|2" {
		t.Fatalf("scoped subject = %q", subject)
	}
	for _, want := range []string{"machines=2 jobs=2 runs=2 failed=1 open=1", "- Customer A:", "- Site A1:"} {
		if !strings.Contains(body, want) {
			t.Fatalf("customer summary body missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "- DupliConsole:") {
		t.Fatalf("customer summary leaked root rollup:\n%s", body)
	}
	// The descendant organization's rollup reflects only its own machine/run.
	siteLine := ""
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "- Site A1:") {
			siteLine = line
		}
	}
	if !strings.Contains(siteLine, "0/1 online, 1 jobs, 1 runs (1 success, 0 warnings, 0 failed), 0 open alerts") {
		t.Fatalf("site rollup line = %q", siteLine)
	}

	// Selecting the leaf organization rolls up only that organization.
	resp, page = saveSummary(map[string][]string{"summary_organization": {site.ID}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Daily summary settings saved") {
		t.Fatalf("save leaf scope = %d %.300s", resp.StatusCode, page)
	}
	subject, body, _, err = a.app.buildDailySummaryMessage(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if subject != "Site A1|"+site.ID+"|1" {
		t.Fatalf("leaf subject = %q", subject)
	}
	if !strings.Contains(body, "machines=1 jobs=1 runs=1 failed=0 open=0") || strings.Contains(body, "- Customer A:") || !strings.Contains(body, "- Site A1:") {
		t.Fatalf("leaf summary body = %s", body)
	}

	// Root scope includes all organizations and their totals plus every rollup.
	resp, page = saveSummary(map[string][]string{"summary_organization": {DefaultOrganizationID}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save root scope = %d", resp.StatusCode)
	}
	subject, body, _, err = a.app.buildDailySummaryMessage(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if subject != "DupliConsole|local|3" {
		t.Fatalf("root subject = %q", subject)
	}
	for _, want := range []string{"machines=3 jobs=3 runs=3 failed=1 open=1", "- DupliConsole:", "- Customer A:", "- Site A1:"} {
		if !strings.Contains(body, want) {
			t.Fatalf("root summary body missing %q:\n%s", want, body)
		}
	}

	// The built-in body includes organization scope and rollups.
	resp, page = saveSummary(map[string][]string{
		"summary_organization": {customer.ID}, "summary_subject": {""}, "summary_body": {""},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save default template = %d", resp.StatusCode)
	}
	_, body, _, err = a.app.buildDailySummaryMessage(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Organization scope: Customer A (2 organizations including sub-organizations)", "Sub-organization rollups:", "- Site A1:"} {
		if !strings.Contains(body, want) {
			t.Fatalf("default summary body missing %q:\n%s", want, body)
		}
	}

	// Unknown organization selections are refused.
	resp, page = saveSummary(map[string][]string{"summary_organization": {"org_missing"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Check the daily summary hour") {
		t.Fatalf("invalid summary org = %d %.200s", resp.StatusCode, page)
	}
}

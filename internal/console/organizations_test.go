package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func createOrgViaUI(t *testing.T, a *testApp, name, parentID string) {
	t.Helper()
	resp, page := a.postForm("/organizations", map[string][]string{"name": {name}, "parent_id": {parentID}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Organization created") || !strings.Contains(string(page), name) {
		t.Fatalf("create org %q: %d %.300s", name, resp.StatusCode, page)
	}
}

func switchOrgViaUI(t *testing.T, a *testApp, orgID string) {
	t.Helper()
	resp, body := a.postForm("/organizations/switch", map[string][]string{"org_id": {orgID}}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("switch org %s: %d %.300s", orgID, resp.StatusCode, body)
	}
}

func orgByParentAndName(t *testing.T, a *testApp, parentID, name string) Organization {
	t.Helper()
	orgs, err := a.store.ListOrganizations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range orgs {
		if o.ParentID == parentID && o.Name == name {
			return o
		}
	}
	t.Fatalf("organization %q under %q not found", name, parentID)
	return Organization{}
}

func TestOrganizationsHierarchyAndScopedViews(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	root, err := a.store.GetOrganization(ctx, DefaultOrganizationID)
	if err != nil || root.Name != "DupliConsole" {
		t.Fatalf("default organization = %+v err=%v", root, err)
	}
	resp, page := a.get("/organizations")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Organization hierarchy") || !strings.Contains(string(page), "DupliConsole") {
		t.Fatalf("organizations page = %d", resp.StatusCode)
	}
	createOrgViaUI(t, a, "Customer A", DefaultOrganizationID)
	customer := orgByParentAndName(t, a, DefaultOrganizationID, "Customer A")
	createOrgViaUI(t, a, "Site A1", customer.ID)
	site := orgByParentAndName(t, a, customer.ID, "Site A1")
	if err := a.store.UpdateOrganization(ctx, customer.ID, "Customer A", site.ID); err != ErrOrganizationCycle {
		t.Fatalf("cycle update err = %v", err)
	}
	// Root deletion is refused.
	resp, page = a.postForm("/organizations/"+DefaultOrganizationID+"/delete", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "root organization cannot be deleted") {
		t.Fatalf("root delete = %d %.200s", resp.StatusCode, page)
	}

	ma := seedMachine(t, a.store, t0, "org-alpha", "Machine Alpha")
	mb := seedMachine(t, a.store, t0, "org-beta", "Machine Beta")
	// Assign alpha to Customer A through the machine profile form.
	resp, page = a.postForm("/machines/"+ma.ID+"/profile", map[string][]string{
		"alias": {"Alpha Alias"}, "group_name": {"Office"}, "tags": {"prod"}, "notes": {"alpha note"},
		"organization_id": {customer.ID},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Organization: Customer A") {
		t.Fatalf("assign machine org = %d %.300s", resp.StatusCode, page)
	}
	if got, _ := a.store.GetMachine(ctx, ma.ID); got.OrganizationID != customer.ID {
		t.Fatalf("assigned organization = %q", got.OrganizationID)
	}
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	ingestCaseRun(t, a, ma, "DB-1", "Alpha Docs", "Fatal", t0.Add(time.Hour))
	ingestCaseRun(t, a, mb, "DB-2", "Beta Photos", "Fatal", t0.Add(time.Hour))
	if err := a.store.AddEvent(ctx, "info", "job", ma.ID, "Alpha org event text", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddEvent(ctx, "info", "job", mb.ID, "Beta org event text", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// In-use organization deletion is refused.
	resp, page = a.postForm("/organizations/"+customer.ID+"/delete", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Move or remove child organizations and machines") {
		t.Fatalf("in-use delete = %d %.200s", resp.StatusCode, page)
	}

	// Root view shows both organizations' machines.
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alpha Alias") || !strings.Contains(string(page), "Machine Beta") {
		t.Fatalf("root machines view = %d", resp.StatusCode)
	}

	// Switching to Customer A scopes machines, jobs, alerts, cases, events and exports.
	switchOrgViaUI(t, a, customer.ID)
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alpha Alias") || strings.Contains(string(page), "Machine Beta") {
		t.Fatalf("customer machines view = %d", resp.StatusCode)
	}
	resp, page = a.get("/jobs")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alpha Docs") || strings.Contains(string(page), "Beta Photos") {
		t.Fatalf("customer jobs view = %d", resp.StatusCode)
	}
	resp, page = a.get("/alerts?resolved=1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "<h3>Backup failed: Alpha Docs</h3>") || strings.Contains(string(page), "<h3>Backup failed: Beta Photos</h3>") {
		t.Fatalf("customer alerts view = %d", resp.StatusCode)
	}
	resp, page = a.get("/cases?status=all")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), `<td data-label="Backup">Alpha Docs</td>`) || strings.Contains(string(page), `<td data-label="Backup">Beta Photos</td>`) {
		t.Fatalf("customer cases view = %d", resp.StatusCode)
	}
	resp, page = a.get("/events")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alpha org event text") || strings.Contains(string(page), "Beta org event text") {
		t.Fatalf("customer events view = %d", resp.StatusCode)
	}
	resp, body := a.get("/export/machines.json")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Alpha Alias") || strings.Contains(string(body), "Machine Beta") {
		t.Fatalf("customer machine export = %d %.200s", resp.StatusCode, body)
	}
	resp, body = a.get("/export/jobs.json")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Alpha Docs") || strings.Contains(string(body), "Beta Photos") {
		t.Fatalf("customer jobs export = %d %.200s", resp.StatusCode, body)
	}
	resp, body = a.get("/export/events.json")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Alpha org event text") || strings.Contains(string(body), "Beta org event text") {
		t.Fatalf("customer events export = %d %.200s", resp.StatusCode, body)
	}

	// The child organization Site A1 has no machines of its own or below.
	switchOrgViaUI(t, a, site.ID)
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Alpha Alias") || strings.Contains(string(page), "Machine Beta") {
		t.Fatalf("site machines view = %d", resp.StatusCode)
	}
	// Back to root shows both again.
	switchOrgViaUI(t, a, DefaultOrganizationID)
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Alpha Alias") || !strings.Contains(string(page), "Machine Beta") {
		t.Fatalf("root machines view after switch = %d", resp.StatusCode)
	}

	// Rename and delete an unused organization.
	createOrgViaUI(t, a, "Temporary Org", customer.ID)
	temp := orgByParentAndName(t, a, customer.ID, "Temporary Org")
	resp, page = a.postForm("/organizations/"+temp.ID, map[string][]string{"name": {"Renamed Org"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Organization updated") || !strings.Contains(string(page), "Renamed Org") {
		t.Fatalf("rename org = %d %.200s", resp.StatusCode, page)
	}
	resp, page = a.postForm("/organizations/"+temp.ID+"/delete", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Organization deleted") {
		t.Fatalf("delete org = %d %.200s", resp.StatusCode, page)
	}
}

func TestIntegrationAPIOrganizationScoping(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	createOrgViaUI(t, a, "Customer A", DefaultOrganizationID)
	customer := orgByParentAndName(t, a, DefaultOrganizationID, "Customer A")
	createOrgViaUI(t, a, "Site A1", customer.ID)
	site := orgByParentAndName(t, a, customer.ID, "Site A1")
	ma := seedMachine(t, a.store, t0, "int-org-alpha", "Alpha Machine")
	mb := seedMachine(t, a.store, t0, "int-org-beta", "Beta Machine")
	if err := a.store.SetMachineOrganization(ctx, ma.ID, customer.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	ingestCaseRun(t, a, ma, "DB-1", "Alpha Docs", "Fatal", t0.Add(time.Hour))
	ingestCaseRun(t, a, mb, "DB-2", "Beta Photos", "Fatal", t0.Add(time.Hour))

	rootKey := createIntegrationKeyViaUI(t, a, map[string][]string{
		"label": {"Root RMM"}, "expiry_days": {"0"}, "integration_scopes": {"machines.read", "alerts.read", "alerts.acknowledge"},
	})
	code, ident, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/identity", rootKey, nil)
	if code != http.StatusOK || ident["organizationId"] != DefaultOrganizationID {
		t.Fatalf("root identity = %d %s", code, raw)
	}
	code, orgPage, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/organizations", rootKey, nil)
	if code != http.StatusOK || !strings.Contains(raw, customer.ID) || !strings.Contains(raw, site.ID) || !strings.Contains(raw, DefaultOrganizationID) {
		t.Fatalf("root organizations = %d %s", code, raw)
	}
	_ = orgPage
	// Root key without includeSubOrganizations sees only its own organization's machines.
	code, machinesPage, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/machines", rootKey, nil)
	if code != http.StatusOK {
		t.Fatalf("root machines = %d %s", code, raw)
	}
	if strings.Contains(raw, "int-org-alpha") || !strings.Contains(raw, "int-org-beta") {
		t.Fatalf("root machines scope = %s", raw)
	}
	// includeSubOrganizations adds child machines and names their organization.
	code, machinesPage, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines?includeSubOrganizations=true", rootKey, nil)
	if code != http.StatusOK || !strings.Contains(raw, "int-org-alpha") || !strings.Contains(raw, "int-org-beta") || !strings.Contains(raw, "Customer A") {
		t.Fatalf("root machines subtree = %d %s", code, raw)
	}
	_ = machinesPage
	// Root key alerts default to root org only; child case appears with includeSubOrganizations.
	code, alertsPage, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/alerts?state=all", rootKey, nil)
	if code != http.StatusOK || strings.Contains(raw, "Alpha Docs") || !strings.Contains(raw, "Beta Photos") {
		t.Fatalf("root alerts scope = %d %s", code, raw)
	}
	_ = alertsPage
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/alerts?state=all&includeSubOrganizations=true", rootKey, nil)
	if code != http.StatusOK || !strings.Contains(raw, "Alpha Docs") || !strings.Contains(raw, "Beta Photos") {
		t.Fatalf("root alerts subtree = %d %s", code, raw)
	}

	// A key created while viewing Customer A belongs to Customer A.
	switchOrgViaUI(t, a, customer.ID)
	childKey := createIntegrationKeyViaUI(t, a, map[string][]string{
		"label": {"Customer RMM"}, "expiry_days": {"30"}, "integration_scopes": {"machines.read", "alerts.read", "alerts.acknowledge"},
	})
	code, ident, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/identity", childKey, nil)
	if code != http.StatusOK || ident["organizationId"] != customer.ID || ident["organizationName"] != "Customer A" {
		t.Fatalf("child identity = %d %s", code, raw)
	}
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/organizations", childKey, nil)
	if code != http.StatusOK || !strings.Contains(raw, customer.ID) || !strings.Contains(raw, site.ID) || strings.Contains(raw, `"id":"local"`) {
		t.Fatalf("child organizations = %d %s", code, raw)
	}
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines", childKey, nil)
	if code != http.StatusOK || !strings.Contains(raw, "int-org-alpha") || strings.Contains(raw, "int-org-beta") {
		t.Fatalf("child machines = %d %s", code, raw)
	}
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines?organizationId="+DefaultOrganizationID, childKey, nil)
	if code != http.StatusNotFound {
		t.Fatalf("child key local org request = %d %s", code, raw)
	}
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines/"+mb.ID, childKey, nil)
	if code != http.StatusNotFound {
		t.Fatalf("child key local machine detail = %d %s", code, raw)
	}
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines/"+ma.ID, childKey, nil)
	if code != http.StatusOK || !strings.Contains(raw, "Customer A") || !strings.Contains(raw, "Alpha Machine") {
		t.Fatalf("child key alpha machine detail = %d %s", code, raw)
	}
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/alerts?state=all", childKey, nil)
	if code != http.StatusOK || !strings.Contains(raw, "Alpha Docs") || strings.Contains(raw, "Beta Photos") || !strings.Contains(raw, "Customer A") {
		t.Fatalf("child alerts = %d %s", code, raw)
	}
	// Events expose actual organization and scoped machine data.
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/events?since="+t0.Format(time.RFC3339), childKey, nil)
	if code != http.StatusOK || !strings.Contains(raw, "int-org-alpha") || strings.Contains(raw, "int-org-beta") ||
		!strings.Contains(raw, `"organizationId":"`+customer.ID+`"`) || !strings.Contains(raw, `"name":"Customer A"`) {
		t.Fatalf("child events = %d %s", code, raw)
	}
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/events?since="+t0.Format(time.RFC3339)+"&includeSubOrganizations=true", childKey, nil)
	if code != http.StatusOK || strings.Contains(raw, "int-org-beta") {
		t.Fatalf("child events subtree = %d %s", code, raw)
	}
	// Child key cannot acknowledge a root-organization alert case.
	cases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	var alphaCase, betaCase AlertCase
	for _, c := range cases {
		if c.MachineID == ma.ID {
			alphaCase = c
		} else if c.MachineID == mb.ID {
			betaCase = c
		}
	}
	if alphaCase.ID == 0 || betaCase.ID == 0 {
		t.Fatalf("cases = %+v", cases)
	}
	code, _, raw = integrationReq(t, a, http.MethodPost, "/integrations/v1/alerts/alc_"+itoa(betaCase.ID)+"/acknowledge", childKey, map[string]string{"reference": "X"})
	if code != http.StatusNotFound {
		t.Fatalf("child ack local case = %d %s", code, raw)
	}
	code, ack, raw := integrationReq(t, a, http.MethodPost, "/integrations/v1/alerts/alc_"+itoa(alphaCase.ID)+"/acknowledge", childKey, map[string]string{"reference": "INC-1"})
	if code != http.StatusOK || ack["organizationId"] != customer.ID {
		t.Fatalf("child ack own case = %d %s", code, raw)
	}
	// Sub-organization query works when no machine is assigned to it.
	code, _, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/machines?organizationId="+site.ID, childKey, nil)
	if code != http.StatusOK || strings.Contains(raw, "int-org-alpha") {
		t.Fatalf("site org machines = %d %s", code, raw)
	}
	// Verify the export includes organizationId for assigned machines.
	switchOrgViaUI(t, a, DefaultOrganizationID)
	resp, body := a.get("/export/machines.json")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export machines = %d", resp.StatusCode)
	}
	var exported struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &exported); err != nil {
		t.Fatal(err)
	}
	foundOrg := false
	for _, item := range exported.Items {
		if item["id"] == ma.ID && item["organizationId"] == customer.ID {
			foundOrg = true
		}
	}
	if !foundOrg {
		t.Fatalf("export missing organizationId: %s", body)
	}
}

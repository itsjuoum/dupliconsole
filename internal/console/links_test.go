package console

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

var linkTokenPattern = regexp.MustCompile(`enrollment_token=([^&"]+)`)

func createLinkViaUI(t *testing.T, a *testApp, label, maxUses string, approval bool) (EnrollmentToken, string) {
	t.Helper()
	form := map[string][]string{"label": {label}, "expiry_hours": {"24"}, "max_uses": {maxUses}}
	if approval {
		form["requires_approval"] = []string{"1"}
	}
	resp, body := a.postForm("/links", form, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Registration link ready") {
		t.Fatalf("create link %s failed: %d %.300s", label, resp.StatusCode, body)
	}
	m := linkTokenPattern.FindSubmatch(body)
	if m == nil {
		t.Fatalf("link token not shown: %.300s", body)
	}
	token := string(m[1])
	tokens, err := a.store.ListEnrollmentTokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range tokens {
		if tok.Label == label {
			return tok, token
		}
	}
	t.Fatalf("created link %s not found", label)
	return EnrollmentToken{}, token
}

func TestRegistrationLinksApprovalReuseRevoke(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()

	link, token := createLinkViaUI(t, a, "Approved rollout", "0", true)
	if link.Encrypted == "" || !link.RequiresApproval || link.MaxUses != 0 {
		t.Fatalf("created link = %+v", link)
	}
	// The stored URL is encrypted at rest and can be copied again later.
	resp, page := a.get("/links")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Approved rollout") || !strings.Contains(string(page), token) {
		t.Fatalf("links page missing stored URL: %d", resp.StatusCode)
	}
	if strings.Contains(link.Encrypted, token) {
		t.Fatal("link token stored without encryption")
	}

	resp, reg := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody("link-approved-1", "Approved One"))
	if resp.StatusCode != http.StatusOK || reg.ClaimLink == "" || reg.JWT != "" {
		t.Fatalf("approval link should create pending enrollment: %d %+v", resp.StatusCode, reg)
	}
	other, _ := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody("other-machine", "Other"))
	_ = other
	// Registering twice with an approval link consumes two uses but stays active for unlimited links.
	pending, err := a.store.PendingEnrollments(ctx, time.Now().UTC())
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending enrollments = %d, %v", len(pending), err)
	}
	for _, e := range pending {
		resp, body := a.postForm("/enrollments/"+e.ID+"/approve", nil, true)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("approve %s failed: %d %.200s", e.ID, resp.StatusCode, body)
		}
	}
	if m, err := a.store.FindMachineByReportedID(ctx, "link-approved-1"); err != nil || m.Status != StatusActive {
		t.Fatalf("approved machine = %+v, %v", m, err)
	}
	if _, err := a.store.FindMachineByReportedID(ctx, "other-machine"); err != nil {
		t.Fatalf("second approved machine missing: %v", err)
	}

	resp, body := a.postForm("/links/"+itoa(link.ID)+"/revoke", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Registration link revoked") {
		t.Fatalf("revoke link failed: %d %.200s", resp.StatusCode, body)
	}
	resp, _ = a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody("after-revoke", "After Revoke"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked link registration = %d, want 401", resp.StatusCode)
	}
}

func TestRegistrationLinkPreloadJSON(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	link, token := createLinkViaUI(t, a, "Preload link", "0", true)
	resp, body := a.get("/links/" + itoa(link.ID) + "/preload.json")
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Disposition"), "preload-") {
		t.Fatalf("preload download = %d %.200s", resp.StatusCode, body)
	}
	var preload struct {
		Args struct {
			Agent []string `json:"agent"`
		} `json:"args"`
	}
	if err := json.Unmarshal(body, &preload); err != nil || len(preload.Args.Agent) != 1 {
		t.Fatalf("preload json = %s err=%v", body, err)
	}
	want := a.baseURL + "/remotecontrol/register?enrollment_token=" + token
	if !strings.Contains(preload.Args.Agent[0], want) {
		t.Fatalf("preload agent arg = %q, want URL %q", preload.Args.Agent[0], want)
	}
}

func TestRegistrationLinkUseLimitAndExpiry(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()

	link, token := createLinkViaUI(t, a, "Two machines", "2", false)
	for i, id := range []string{"limited-1", "limited-2"} {
		resp, reg := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody(id, "Limited "+id))
		if resp.StatusCode != http.StatusOK || reg.JWT == "" {
			t.Fatalf("auto link registration %d failed: %d %+v", i+1, resp.StatusCode, reg)
		}
	}
	resp, _ := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody("limited-3", "Limited 3"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("exhausted link registration = %d, want 401", resp.StatusCode)
	}
	got, _ := a.store.GetEnrollmentToken(ctx, link.ID)
	if got.Uses != 2 || !got.Exhausted() {
		t.Fatalf("link after uses = %+v", got)
	}
	resp, page := a.get("/links")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "2 / 2 used") || !strings.Contains(string(page), "Exhausted") {
		t.Fatalf("links page does not show exhaustion")
	}

	// An expired link cannot enroll.
	now := time.Now().UTC()
	expiredToken := "dt1_expired_link"
	if _, err := a.store.CreateEnrollmentLink(ctx, EnrollmentLink{
		Label: "Expired", TokenHash: sha256Hex(expiredToken), Prefix: tokenPrefix(expiredToken),
		MaxUses: 1, Now: now.Add(-2 * time.Hour), Expires: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	resp, _ = a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+expiredToken, registerBody("expired-link-machine", "Expired"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired link registration = %d, want 401", resp.StatusCode)
	}
}

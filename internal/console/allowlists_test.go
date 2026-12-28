package console

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIPAllowlists(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()

	resp, page := a.postForm("/settings/allowlists", map[string][]string{
		"dashboard_allowlist": {"127.0.0.0/8"},
		"api_allowlist":       {"203.0.113.0/24, 2001:db8::/32"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "IP allowlists saved") {
		t.Fatalf("save allowlists: %d %.200s", resp.StatusCode, page)
	}
	if got, _, _ := a.store.GetSetting(ctx, "security.allowlist.dashboard"); got != "127.0.0.0/8" {
		t.Fatalf("dashboard allowlist = %q", got)
	}
	if got, _, _ := a.store.GetSetting(ctx, "security.allowlist.api"); got != "203.0.113.0/24, 2001:db8::/32" {
		t.Fatalf("api allowlist = %q", got)
	}

	call := func(remote, path string) int {
		req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		a.app.ServeHTTP(rec, req)
		return rec.Code
	}
	// Dashboard allowlist covers UI/login; API allowlist covers /api and /remotecontrol.
	if got := call("127.0.0.1:4000", "/login"); got != http.StatusOK {
		t.Fatalf("allowed login = %d", got)
	}
	if got := call("198.51.100.5:4000", "/login"); got != http.StatusForbidden {
		t.Fatalf("blocked login = %d", got)
	}
	if got := call("203.0.113.9:4000", "/api/summary"); got == http.StatusForbidden {
		t.Fatal("allowed API address was blocked")
	}
	if got := call("127.0.0.1:4000", "/api/summary"); got != http.StatusForbidden {
		t.Fatalf("dashboard address allowed on API = %d", got)
	}
	if got := call("2001:db8::1", "/remotecontrol/certificates"); got == http.StatusForbidden {
		t.Fatal("allowed IPv6 API address was blocked")
	}
	if got := call("198.51.100.5:4000", "/healthz"); got != http.StatusOK {
		t.Fatalf("healthz should stay open = %d", got)
	}

	// Invalid entries and a lockout of the current dashboard address are refused.
	for _, form := range []map[string][]string{
		{"dashboard_allowlist": {"not-an-ip"}, "api_allowlist": {""}},
		{"dashboard_allowlist": {"203.0.113.0/24"}, "api_allowlist": {""}},
	} {
		resp, page := a.postForm("/settings/allowlists", form, true)
		if resp.StatusCode != http.StatusOK || (!strings.Contains(string(page), "Enter comma-separated") && !strings.Contains(string(page), "would block your current address")) {
			t.Fatalf("bad allowlist accepted: %d %.200s", resp.StatusCode, page)
		}
	}
	if got, _, _ := a.store.GetSetting(ctx, "security.allowlist.dashboard"); got != "127.0.0.0/8" {
		t.Fatalf("invalid save changed allowlist = %q", got)
	}
}

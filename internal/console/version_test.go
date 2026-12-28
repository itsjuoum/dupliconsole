package console

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseVersionManifestAndVersionOlder(t *testing.T) {
	m, err := parseVersionManifest([]byte("//SIGJSONv1: abc\n//SIGJSONv1: def\n{\"Displayname\":\"Duplicati v2.4.2.101\",\"Version\":\"2.4.2.101\",\"ReleaseTime\":\"2026-12-18T00:00:00Z\"}\n"))
	if err != nil || m.Version != "2.4.2.101" || m.Displayname != "Duplicati v2.4.2.101" {
		t.Fatalf("manifest = %+v err=%v", m, err)
	}
	if _, err := parseVersionManifest([]byte("no json here")); err == nil {
		t.Fatal("invalid manifest accepted")
	}
	cases := []struct {
		server, latest string
		want           bool
	}{
		{"2.4.1.2", "2.4.2.101", true},
		{"2.4.2.101", "2.4.2.101", false},
		{"2.4.10", "2.4.9", false},
		{"v2.4.1.2", "2.4.2.0", true},
		{"", "2.4.2.0", false},
		{"2.4.2.0", "", false},
	}
	for _, tc := range cases {
		if got := versionOlder(tc.server, tc.latest); got != tc.want {
			t.Errorf("versionOlder(%q,%q)=%v want %v", tc.server, tc.latest, got, tc.want)
		}
	}
}

func TestVersionChannelCacheRefreshAndOutdatedHighlight(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stable/latest-v2.manifest" {
			_, _ = w.Write([]byte("//SIGJSONv1: abc\n{\"Displayname\":\"Duplicati v2.4.2.101\",\"Version\":\"2.4.2.101\",\"ReleaseTime\":\"2026-12-18T00:00:00Z\"}\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer fake.Close()
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "version-machine", "Version Box")
	if err := a.store.SetSetting(ctx, "version.manifest_base", fake.URL); err != nil {
		t.Fatal(err)
	}
	resp, page := a.postForm("/settings/version", map[string][]string{
		"version_channel": {"stable"}, "version_auto_hours": {"24"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Duplicati version channel settings saved") {
		t.Fatalf("save version settings: %d %.200s", resp.StatusCode, page)
	}
	if got, _, _ := a.store.GetSetting(ctx, "version.channel"); got != "stable" {
		t.Fatalf("channel = %q", got)
	}
	if got, _, _ := a.store.GetSetting(ctx, "version.auto_refresh_hours"); got != "24" {
		t.Fatalf("auto hours = %q", got)
	}
	resp, page = a.postForm("/settings/version/refresh", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Duplicati version channel refreshed") || !strings.Contains(string(page), "Latest 2.4.2.101") {
		t.Fatalf("refresh version channel: %d %.300s", resp.StatusCode, page)
	}
	if got, _, _ := a.store.GetSetting(ctx, "version.latest"); got != "2.4.2.101" {
		t.Fatalf("cached latest = %q", got)
	}
	if got, _, _ := a.store.GetSetting(ctx, "version.checked_at"); got == "" {
		t.Fatal("checked timestamp missing")
	}
	// The machine reports 2.4.1.2 and is highlighted as outdated on list and detail pages.
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Update") || !strings.Contains(string(page), "Version Box") {
		t.Fatalf("machine list outdated highlight = %d", resp.StatusCode)
	}
	resp, page = a.get("/machines/" + m.ID)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Update available") || !strings.Contains(string(page), "2.4.2.101") {
		t.Fatalf("machine detail outdated highlight = %d", resp.StatusCode)
	}
	// Manual refresh errors are stored and reported.
	_ = a.store.SetSetting(ctx, "version.manifest_base", fake.URL)
	if err := a.store.SetSetting(ctx, "version.channel", "beta"); err != nil {
		t.Fatal(err)
	}
	resp, page = a.postForm("/settings/version/refresh", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Could not read the Duplicati update manifest") {
		t.Fatalf("failed refresh: %d %.200s", resp.StatusCode, page)
	}
	if got, _, _ := a.store.GetSetting(ctx, "version.error"); got == "" {
		t.Fatal("version error not recorded")
	}
}

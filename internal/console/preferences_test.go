package console

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPerUserDisplayPreferences(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

	// Invalid table row count is rejected.
	resp, page := a.postForm("/preferences", map[string][]string{
		"theme": {"dark"}, "density": {"compact"}, "language": {"en"}, "landing": {"machines"}, "table_rows": {"7"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Choose a valid display preference") {
		t.Fatalf("invalid preferences = %d %.200s", resp.StatusCode, page)
	}

	resp, page = a.postForm("/preferences", map[string][]string{
		"theme": {"dark"}, "density": {"compact"}, "language": {"en"}, "landing": {"machines"}, "table_rows": {"10"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Display preferences saved") {
		t.Fatalf("save preferences = %d %.200s", resp.StatusCode, page)
	}
	if !strings.Contains(string(page), `data-theme="dark"`) || !strings.Contains(string(page), "density-compact") || !strings.Contains(string(page), `lang="en"`) {
		t.Fatalf("saved preferences not applied to shell")
	}
	prefs, _ := a.store.GetUserPreferences(ctx, 1)
	if prefs.Theme != "dark" || prefs.Density != "compact" || prefs.Landing != "machines" || prefs.TableRows != 10 || prefs.Language != "en" {
		t.Fatalf("stored preferences = %+v", prefs)
	}

	// The top-bar theme toggle endpoint saves only the theme and preserves the rest.
	resp, body := a.postForm("/preferences/theme", map[string][]string{"theme": {"light"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"theme":"light"`) {
		t.Fatalf("theme endpoint = %d %s", resp.StatusCode, body)
	}
	prefs, _ = a.store.GetUserPreferences(ctx, 1)
	if prefs.Theme != "light" || prefs.Density != "compact" || prefs.Landing != "machines" || prefs.TableRows != 10 {
		t.Fatalf("theme endpoint changed other prefs: %+v", prefs)
	}
	resp, page = a.get("/preferences")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), `data-theme="light"`) {
		t.Fatalf("light theme page = %d", resp.StatusCode)
	}

	// Table row preference caps the machines table.
	for i := 0; i < 12; i++ {
		if _, err := a.store.db.ExecContext(ctx, `INSERT INTO machines(id, reported_machine_id, machine_name, status, token_id, metadata_json, created_at, approved_at) VALUES(?, ?, ?, ?, ?, '{}', ?, ?)`,
			fmt.Sprintf("m_pref_%02d", i), fmt.Sprintf("pref-%02d", i), fmt.Sprintf("Pref Machine %02d", i), StatusActive, fmt.Sprintf("tok-%02d", i), nowText(t0), nowText(t0)); err != nil {
			t.Fatal(err)
		}
	}
	resp, page = a.get("/machines")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("machines page = %d", resp.StatusCode)
	}
	if got := strings.Count(string(page), `<td data-label="Machine">`); got != 10 {
		t.Fatalf("machine table rows = %d, want 10", got)
	}

	// Regular users get their own preferences and landing-page redirect.
	hash, err := hashPassword("prefpassword")
	if err != nil {
		t.Fatal(err)
	}
	user, err := a.store.CreateUser(ctx, "prefuser", hash, RoleUser, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.SaveUserPreferences(ctx, UserPreferences{UserID: user.ID, Theme: "dark", Density: "compact", Language: "en", Landing: "machines", TableRows: 25}, t0); err != nil {
		t.Fatal(err)
	}
	client := newBrowserClient(t)
	loginResp, err := client.PostForm(a.url("/login"), map[string][]string{"username": {"prefuser"}, "password": {"prefpassword"}})
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || loginResp.Request.URL.Path != "/machines" {
		t.Fatalf("regular user login landing = %d path=%s", loginResp.StatusCode, loginResp.Request.URL.Path)
	}
	if !strings.Contains(string(loginBody), `data-theme="dark"`) || !strings.Contains(string(loginBody), "density-compact") {
		t.Fatalf("regular user shell missing preferences")
	}
	csrfMatch := csrfPattern.FindSubmatch(loginBody)
	if csrfMatch == nil {
		t.Fatal("regular user page missing csrf")
	}
	resp, body = clientGet(t, client, a.url("/preferences"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Display and language") {
		t.Fatalf("regular user preferences page = %d", resp.StatusCode)
	}
	prefResp, err := client.PostForm(a.url("/preferences"), map[string][]string{
		"csrf": {string(csrfMatch[1])}, "theme": {"system"}, "density": {"comfortable"}, "language": {"en"}, "landing": {"jobs"}, "table_rows": {"50"},
	})
	if err != nil {
		t.Fatal(err)
	}
	prefBody, _ := io.ReadAll(prefResp.Body)
	prefResp.Body.Close()
	if prefResp.StatusCode != http.StatusOK || !strings.Contains(string(prefBody), "Display preferences saved") {
		t.Fatalf("regular user save preferences = %d %.200s", prefResp.StatusCode, prefBody)
	}
	prefs, _ = a.store.GetUserPreferences(ctx, user.ID)
	if prefs.Landing != "jobs" || prefs.TableRows != 50 || prefs.Theme != "system" || prefs.Density != "comfortable" {
		t.Fatalf("regular user prefs = %+v", prefs)
	}
	// The admin setting page stays admin-only for regular users.
	resp, _ = clientGet(t, client, a.url("/settings"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("regular user settings status = %d", resp.StatusCode)
	}
}

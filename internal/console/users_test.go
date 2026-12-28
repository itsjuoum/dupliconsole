package console

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newBrowserClient(t *testing.T) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 10 * time.Second}
}

func loginTestClient(t *testing.T, a *testApp, client *http.Client, username, password string) string {
	t.Helper()
	resp, err := client.PostForm(a.url("/login"), map[string][]string{"username": {username}, "password": {password}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s status %d: %.200s", username, resp.StatusCode, body)
	}
	m := csrfPattern.FindSubmatch(body)
	if m == nil {
		t.Fatalf("login %s did not reach an authenticated page", username)
	}
	return string(m[1])
}

func clientGet(t *testing.T, client *http.Client, url string) (*http.Response, []byte) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func TestLegacySingleAdminMigratesToUsers(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	if _, err := s.db.Exec(`INSERT INTO admins(id, password_hash, created_at) VALUES(1, 'legacy-hash', ?)`, nowText(now)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO sessions(id_hash, admin_id, csrf, created_at, expires_at) VALUES('legacy-session', 1, 'csrf', ?, ?)`, nowText(now), nowText(now.Add(24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	u, err := s2.GetUserByUsername(context.Background(), "admin")
	if err != nil || u.PasswordHash != "legacy-hash" || !u.IsAdmin() {
		t.Fatalf("migrated admin = %+v, %v", u, err)
	}
	sess, err := s2.GetSession(context.Background(), "legacy-session", now.Add(time.Hour))
	if err != nil || sess.UserID != u.ID || sess.Username != "admin" || !sess.IsAdmin() {
		t.Fatalf("migrated session = %+v, %v", sess, err)
	}
}

func TestUserRolesAndMachineVisibility(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	m1 := seedMachine(t, a.store, now, "reported-alpha", "Alpha NAS")
	m2 := seedMachine(t, a.store, now, "reported-beta", "Beta NAS")
	if err := a.store.SetMachineProfile(ctx, m1.ID, "", "", "Office"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineProfile(ctx, m2.ID, "", "", "Home"); err != nil {
		t.Fatal(err)
	}
	hash, err := hashPassword("reader-pass-123")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := a.store.CreateUser(ctx, "reader", hash, RoleUser, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetUserGrants(ctx, reader.ID, []string{"Office"}, nil); err != nil {
		t.Fatal(err)
	}
	client := newBrowserClient(t)
	csrf := loginTestClient(t, a, client, "reader", "reader-pass-123")
	resp, body := clientGet(t, client, a.url("/machines"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Alpha NAS") || strings.Contains(string(body), "Beta NAS") {
		t.Fatalf("reader machine list leaked or missed machines: %d", resp.StatusCode)
	}
	resp, body = clientGet(t, client, a.url("/machines/"+m2.ID))
	if resp.StatusCode != http.StatusNotFound || strings.Contains(string(body), "Beta NAS") {
		t.Fatalf("reader opened ungranted machine: %d", resp.StatusCode)
	}
	for _, path := range []string{"/settings", "/users"} {
		resp, _ = clientGet(t, client, a.url(path))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("reader GET %s = %d, want 403", path, resp.StatusCode)
		}
	}
	resp, apiBody := clientGet(t, client, a.url("/api/v1/machines"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reader api machines = %d", resp.StatusCode)
	}
	if !strings.Contains(string(apiBody), "Alpha NAS") || strings.Contains(string(apiBody), "Beta NAS") {
		t.Fatalf("API leaked ungranted machines: %s", apiBody)
	}
	// A read-only user cannot submit admin mutations even with a valid CSRF token.
	resp, err = client.PostForm(a.url("/machines/"+m1.ID+"/profile"), map[string][]string{"csrf": {csrf}, "alias": {"Hacked"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("reader profile update = %d: %.200s", resp.StatusCode, body)
	}
}

func TestAdminCreatesDisablesAndDeletesUsers(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	m := seedMachine(t, a.store, time.Now().UTC(), "reported-user-m", "User Machine")
	resp, body := a.postForm("/users", map[string][]string{
		"username": {"operator"}, "password": {"operator-pass-123"}, "role": {"user"},
		"machines": {m.ID},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "operator") || !strings.Contains(string(body), "User created") {
		t.Fatalf("create user failed: %d %.300s", resp.StatusCode, body)
	}
	u, err := a.store.GetUserByUsername(ctx, "operator")
	if err != nil || u.Role != RoleUser {
		t.Fatalf("created user = %+v, %v", u, err)
	}
	grants, _ := a.store.ListUserGrants(ctx, u.ID)
	if len(grants) != 1 || grants[0].Scope != "machine" || grants[0].Value != m.ID {
		t.Fatalf("grants = %+v", grants)
	}
	// Log in as the new user, then disable the account from the admin session.
	readerClient := newBrowserClient(t)
	loginTestClient(t, a, readerClient, "operator", "operator-pass-123")
	resp, body = a.postForm("/users/"+itoa(u.ID)+"/update", map[string][]string{
		"username": {"operator"}, "password": {"new-operator-pass"}, "role": {"user"},
	}, true) // enabled omitted = disabled
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "User updated") {
		t.Fatalf("disable user failed: %d %.300s", resp.StatusCode, body)
	}
	// Disabling kills the user's sessions.
	resp, _ = clientGet(t, readerClient, a.url("/machines"))
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("disabled user still has access: %s", resp.Request.URL.Path)
	}
	// Re-enable with the new password.
	resp, body = a.postForm("/users/"+itoa(u.ID)+"/update", map[string][]string{
		"username": {"operator"}, "role": {"user"}, "enabled": {"1"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "User updated") {
		t.Fatalf("re-enable user failed: %d %.300s", resp.StatusCode, body)
	}
	loginTestClient(t, a, newBrowserClient(t), "operator", "new-operator-pass")
	resp, body = a.postForm("/users/"+itoa(u.ID)+"/delete", map[string][]string{}, true)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "operator-pass") {
		t.Fatalf("delete user failed: %d %.200s", resp.StatusCode, body)
	}
	if _, err := a.store.GetUser(ctx, u.ID); err == nil {
		t.Fatal("deleted user still exists")
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

package console

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPreferencesOwnsUserAccountSettings(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()

	hash, err := hashPassword("old-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.CreateUser(ctx, "accountuser", hash, RoleUser, now); err != nil {
		t.Fatal(err)
	}
	client := newBrowserClient(t)
	csrf := loginTestClient(t, a, client, "accountuser", "old-password-123")
	resp, page := clientGet(t, client, a.url("/preferences"))
	if resp.StatusCode != 200 || !strings.Contains(string(page), `action="`+a.baseURL+`/preferences/password"`) || !strings.Contains(string(page), `id="security"`) {
		t.Fatalf("preferences missing account password/security settings: %d %.300s", resp.StatusCode, page)
	}
	resp, err = client.PostForm(a.url("/preferences/password"), map[string][]string{
		"csrf": {csrf}, "current_password": {"old-password-123"}, "new_password": {"new-password-456"}, "confirm_password": {"new-password-456"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Password changed. Other sessions were signed out.") {
		t.Fatalf("password change = %d %.300s", resp.StatusCode, body)
	}
	oldClient := newBrowserClient(t)
	if resp, _ := clientPostForm(t, a, oldClient, "/login", map[string][]string{"username": {"accountuser"}, "password": {"old-password-123"}}); resp.Request.URL.Path != "/login" {
		t.Fatalf("old password still accepted: %s", resp.Request.URL.Path)
	}
	newClient := newBrowserClient(t)
	loginTestClient(t, a, newClient, "accountuser", "new-password-456")

	resp2, adminPage := a.get("/settings")
	if resp2.StatusCode != 200 || strings.Contains(string(adminPage), `action="`+a.baseURL+`/settings/password"`) || strings.Contains(string(adminPage), `id="appearance"`) {
		t.Fatalf("admin settings still contains user account panels: %d", resp2.StatusCode)
	}
}

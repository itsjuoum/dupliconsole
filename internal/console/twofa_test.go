package console

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

var recoveryCodesPattern = regexp.MustCompile(`(?s)id="new-recovery-codes"[^>]*>(.*?)</textarea>`)

func clientPostForm(t *testing.T, a *testApp, client *http.Client, path string, values map[string][]string) (*http.Response, []byte) {
	t.Helper()
	resp, err := client.PostForm(a.url(path), values)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, body
}

func TestTOTPEnrollmentLoginAndRecoveryCodes(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	step := now.Unix() / totpPeriodSeconds

	resp, body := a.postForm("/preferences/2fa/totp/begin", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "/preferences/2fa/totp-qr.png") {
		t.Fatalf("TOTP begin = %d %.400s", resp.StatusCode, body)
	}
	resp, png := a.get("/preferences/2fa/totp-qr.png")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" || string(png[:4]) != "\x89PNG" {
		t.Fatalf("TOTP QR = %d type=%s len=%d", resp.StatusCode, resp.Header.Get("Content-Type"), len(png))
	}
	encrypted, enabled, _, err := a.store.GetTOTP(ctx, 1)
	if err != nil || enabled || !strings.HasPrefix(encrypted, encryptedPrefix) {
		t.Fatalf("pending TOTP = %q enabled=%v err=%v", encrypted, enabled, err)
	}
	secret, err := decryptWithStore(ctx, a.store, encrypted)
	if err != nil || secret == "" || strings.Contains(encrypted, secret) {
		t.Fatalf("stored TOTP secret = %q err=%v", secret, err)
	}
	confirmCode, ok := totpCode(secret, step-1)
	if !ok {
		t.Fatal("could not generate TOTP code")
	}
	resp, body = a.postForm("/preferences/2fa/totp/confirm", map[string][]string{"code": {confirmCode}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Two-factor authentication enabled") {
		t.Fatalf("TOTP confirm = %d %.500s", resp.StatusCode, body)
	}
	m := recoveryCodesPattern.FindSubmatch(body)
	if m == nil {
		t.Fatal("recovery codes were not shown after TOTP confirmation")
	}
	codes := splitConfigLines(string(m[1]))
	if len(codes) != recoveryCodeCount {
		t.Fatalf("recovery codes = %d, want %d", len(codes), recoveryCodeCount)
	}

	// A fresh browser session still needs the second factor after the password.
	anon := newBrowserClient(t)
	resp, body = clientPostForm(t, a, anon, "/login", map[string][]string{"username": {"admin"}, "password": {"correct horse battery"}})
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/login/2fa" || !strings.Contains(string(body), "Two-factor authentication") {
		t.Fatalf("password login did not enter 2FA: %d %s %.300s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	resp, still := clientGet(t, anon, a.url("/preferences"))
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("2FA pending session reached protected page %s", resp.Request.URL.Path)
	}
	_ = still
	resp, body = clientPostForm(t, a, anon, "/login/2fa", map[string][]string{"code": {"000000"}})
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "That authentication code is not correct.") {
		t.Fatalf("wrong TOTP = %d %.300s", resp.StatusCode, body)
	}
	loginCode, ok := totpCode(secret, time.Now().UTC().Unix()/totpPeriodSeconds)
	if !ok {
		t.Fatal("could not generate login TOTP code")
	}
	resp, body = clientPostForm(t, a, anon, "/login/2fa", map[string][]string{"code": {loginCode}})
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/" || !strings.Contains(string(body), "Overview") {
		t.Fatalf("TOTP login = %d %s %.300s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	// Replaying the same TOTP step is rejected.
	resp, body = clientPostForm(t, a, anon, "/logout", map[string][]string{"csrf": {string(csrfPattern.FindSubmatch(body)[1])}})
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/login" {
		t.Fatalf("logout = %d %s", resp.StatusCode, resp.Request.URL.Path)
	}
	resp, body = clientPostForm(t, a, anon, "/login", map[string][]string{"username": {"admin"}, "password": {"correct horse battery"}})
	if resp.Request.URL.Path != "/login/2fa" {
		t.Fatalf("second login path = %s", resp.Request.URL.Path)
	}
	resp, body = clientPostForm(t, a, anon, "/login/2fa", map[string][]string{"code": {loginCode}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP = %d %.300s", resp.StatusCode, body)
	}
	// A recovery code works once and cannot be reused.
	resp, body = clientPostForm(t, a, anon, "/login/2fa", map[string][]string{"code": {codes[0]}})
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/" {
		t.Fatalf("recovery login = %d %s %.300s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	csrf := string(csrfPattern.FindSubmatch(body)[1])
	resp, _ = clientPostForm(t, a, anon, "/logout", map[string][]string{"csrf": {csrf}})
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("logout after recovery path = %s", resp.Request.URL.Path)
	}
	resp, body = clientPostForm(t, a, anon, "/login", map[string][]string{"username": {"admin"}, "password": {"correct horse battery"}})
	if resp.Request.URL.Path != "/login/2fa" {
		t.Fatalf("third login path = %s", resp.Request.URL.Path)
	}
	resp, body = clientPostForm(t, a, anon, "/login/2fa", map[string][]string{"code": {codes[0]}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused recovery code = %d %.300s", resp.StatusCode, body)
	}
	resp, body = clientPostForm(t, a, anon, "/login/2fa/cancel", nil)
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("cancel 2FA path = %s", resp.Request.URL.Path)
	}

	// Disabling clears the secret and recovery codes, and login no longer asks for 2FA.
	resp, body = a.postForm("/preferences/2fa/totp/disable", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Authenticator app two-factor authentication disabled.") {
		t.Fatalf("disable TOTP = %d %.300s", resp.StatusCode, body)
	}
	if _, enabled, _, err := a.store.GetTOTP(ctx, 1); err != nil || enabled {
		t.Fatalf("TOTP still enabled after disable: %v %v", enabled, err)
	}
	resp, body = clientPostForm(t, a, anon, "/login", map[string][]string{"username": {"admin"}, "password": {"correct horse battery"}})
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/" || !strings.Contains(string(body), "Overview") {
		t.Fatalf("login after disabling 2FA = %d %s", resp.StatusCode, resp.Request.URL.Path)
	}
}

func TestWebAuthnSupportAndRegistrationBegin(t *testing.T) {
	for _, tc := range []struct {
		base string
		ok   bool
	}{
		{"https://console.example.test/base", true},
		{"http://localhost:8267", true},
		{"http://console.example.test", false},
		{"https://192.168.1.20:8267", false},
	} {
		wa, err := webauthnForBase(tc.base)
		if (err == nil) != tc.ok {
			t.Fatalf("webauthnForBase(%q) err=%v ok=%v", tc.base, err, tc.ok)
		}
		if err == nil && (wa.Config.RPID != "console.example.test" && wa.Config.RPID != "localhost") {
			t.Fatalf("RPID for %q = %q", tc.base, wa.Config.RPID)
		}
	}

	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	cred := webauthn.Credential{ID: []byte{1, 2, 3, 4}, PublicKey: []byte{5, 6, 7, 8}}
	if err := a.store.AddWebAuthnCredential(ctx, 1, "YubiKey", cred, now); err != nil {
		t.Fatal(err)
	}
	list, err := a.store.ListWebAuthnCredentials(ctx, 1)
	if err != nil || len(list) != 1 || list[0].Name != "YubiKey" || list[0].ID != base64.RawURLEncoding.EncodeToString(cred.ID) {
		t.Fatalf("stored credentials = %+v err=%v", list, err)
	}
	if has, err := a.store.HasSecondFactor(ctx, 1); err != nil || !has {
		t.Fatalf("HasSecondFactor = %v err=%v", has, err)
	}
	cred.Authenticator.SignCount = 7
	if err := a.store.UpdateWebAuthnCredential(ctx, 1, cred, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, _ = a.store.ListWebAuthnCredentials(ctx, 1)
	if len(list) != 1 || list[0].Credential.Authenticator.SignCount != 7 || list[0].LastUsedAt == nil {
		t.Fatalf("updated credential = %+v", list)
	}

	// Registration begin returns creation options for the configured HTTPS origin.
	oldBase := a.app.cfg.BaseURL
	a.app.cfg.BaseURL = "https://console.example.test"
	reqBody := bytes.NewBufferString(`{"name":"Laptop"}`)
	req, _ := http.NewRequest(http.MethodPost, a.url("/preferences/webauthn/register/begin"), reqBody)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", a.csrf)
	resp, err := a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register begin = %d %.300s", resp.StatusCode, body)
	}
	var creation struct {
		PublicKey struct {
			RP struct {
				ID string `json:"id"`
			} `json:"rp"`
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
			ExcludeCredentials []struct {
				ID string `json:"id"`
			} `json:"excludeCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(body, &creation); err != nil {
		t.Fatalf("creation options JSON: %v %s", err, body)
	}
	if creation.PublicKey.RP.ID != "console.example.test" || creation.PublicKey.Challenge == "" || creation.PublicKey.User.ID == "" || len(creation.PublicKey.ExcludeCredentials) != 1 {
		t.Fatalf("creation options = %+v", creation.PublicKey)
	}
	// Finishing with an invalid response is rejected.
	req, _ = http.NewRequest(http.MethodPost, a.url("/preferences/webauthn/register/finish"), bytes.NewBufferString(`{"id":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", a.csrf)
	resp, err = a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "webauthn_failed") {
		t.Fatalf("invalid register finish = %d %.300s", resp.StatusCode, body)
	}
	a.app.cfg.BaseURL = oldBase

	// Password sign-in requires 2FA and offers WebAuthn when a credential exists.
	anon := newBrowserClient(t)
	resp2, page := clientPostForm(t, a, anon, "/login", map[string][]string{"username": {"admin"}, "password": {"correct horse battery"}})
	if resp2.Request.URL.Path != "/login/2fa" || !strings.Contains(string(page), "Use passkey or security key") {
		t.Fatalf("WebAuthn 2FA page = %s %.300s", resp2.Request.URL.Path, page)
	}
	a.app.cfg.BaseURL = "https://console.example.test"
	defer func() { a.app.cfg.BaseURL = oldBase }()
	req, _ = http.NewRequest(http.MethodPost, a.url("/login/2fa/webauthn/begin"), bytes.NewBufferString(`{}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = anon.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("WebAuthn login begin = %d %.300s", resp.StatusCode, body)
	}
	var assertion struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(body, &assertion); err != nil {
		t.Fatalf("assertion options JSON: %v %s", err, body)
	}
	if assertion.PublicKey.Challenge == "" || len(assertion.PublicKey.AllowCredentials) != 1 || assertion.PublicKey.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(cred.ID) {
		t.Fatalf("assertion options = %+v", assertion.PublicKey)
	}

	if removed, err := a.store.DeleteWebAuthnCredential(ctx, 1, list[0].ID); err != nil || !removed {
		t.Fatalf("delete credential = %v err=%v", removed, err)
	}
}

package console

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

type mockOIDC struct {
	mu            sync.Mutex
	server        *httptest.Server
	privateKey    *rsa.PrivateKey
	clientID      string
	clientSec     string
	codes         map[string]mockCode
	subject       string
	email         string
	preferred     string
	emailVerified bool
	wrongKey      bool
}

type mockCode struct {
	nonce string
	state string
}

func newMockOIDC(t *testing.T, clientID, secret string) *mockOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockOIDC{privateKey: key, clientID: clientID, clientSec: secret, codes: map[string]mockCode{}, subject: "sub-alice", email: "alice@example.com", preferred: "alice", emailVerified: true}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/jwks",
			"response_types_supported": []string{"code"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &m.privateKey.PublicKey, KeyID: "test-key", Algorithm: "RS256", Use: "sig"}}}
		_ = json.NewEncoder(w).Encode(set)
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		redirectURI := r.URL.Query().Get("redirect_uri")
		if redirectURI == "" || r.URL.Query().Get("client_id") != m.clientID || r.URL.Query().Get("response_type") != "code" {
			http.Error(w, "bad authorize request", http.StatusBadRequest)
			return
		}
		code := randomURLToken(12)
		m.mu.Lock()
		m.codes[code] = mockCode{nonce: r.URL.Query().Get("nonce"), state: r.URL.Query().Get("state")}
		m.mu.Unlock()
		u, _ := url.Parse(redirectURI)
		q := u.Query()
		q.Set("code", code)
		q.Set("state", r.URL.Query().Get("state"))
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != m.clientID || r.PostForm.Get("client_secret") != m.clientSec {
			http.Error(w, "bad client", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		code, ok := m.codes[r.PostForm.Get("code")]
		delete(m.codes, r.PostForm.Get("code"))
		sub, email, preferred, emailVerified := m.subject, m.email, m.preferred, m.emailVerified
		key := m.privateKey
		if m.wrongKey {
			other, _ := rsa.GenerateKey(rand.Reader, 2048)
			key = other
		}
		m.mu.Unlock()
		if !ok {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		base := "http://" + r.Host
		now := time.Now().UTC()
		claims := map[string]any{
			"iss": base, "aud": m.clientID, "sub": sub, "email": email, "email_verified": emailVerified,
			"preferred_username": preferred, "nonce": code.nonce,
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}
		payload, _ := json.Marshal(claims)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "test-key"))
		if err != nil {
			http.Error(w, "signer", http.StatusInternalServerError)
			return
		}
		jws, err := signer.Sign(payload)
		if err != nil {
			http.Error(w, "sign", http.StatusInternalServerError)
			return
		}
		token, err := jws.CompactSerialize()
		if err != nil {
			http.Error(w, "serialize", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": token, "access_token": "unused", "token_type": "Bearer"})
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockOIDC) setIdentity(subject, email, preferred string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subject, m.email, m.preferred = subject, email, preferred
}

func (m *mockOIDC) setEmailVerified(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.emailVerified = v
}

func (m *mockOIDC) setWrongKey(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.wrongKey = v
}

func ssoFormValues(m *mockOIDC, enabled bool, extra map[string][]string) map[string][]string {
	values := map[string][]string{
		"sso_provider_name":   {"Mock SSO"},
		"sso_issuer":          {m.server.URL},
		"sso_client_id":       {m.clientID},
		"sso_scopes":          {"openid email profile"},
		"sso_allowed_domains": {"example.com"},
		"sso_auto_provision":  {"1"},
	}
	if enabled {
		values["sso_enabled"] = []string{"1"}
	}
	for k, v := range extra {
		values[k] = v
	}
	return values
}

func TestOIDCSSOSettingsAndLoginFlow(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	mock := newMockOIDC(t, "console-client", "super-secret")

	// Settings validation rejects an invalid issuer.
	resp, page := a.postForm("/settings/sso", ssoFormValues(mock, true, map[string][]string{
		"sso_issuer": {"not-a-url"}, "sso_client_secret": {"super-secret"},
	}), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Check the SSO issuer URL") {
		t.Fatalf("invalid SSO settings = %d %.200s", resp.StatusCode, page)
	}
	// Save valid enabled settings.
	resp, page = a.postForm("/settings/sso", ssoFormValues(mock, true, map[string][]string{"sso_client_secret": {"super-secret"}}), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "SSO settings saved") {
		t.Fatalf("save SSO settings = %d %.300s", resp.StatusCode, page)
	}
	if !strings.Contains(string(page), "Redirect URI to register with the provider") || !strings.Contains(string(page), "/sso/callback") {
		t.Fatalf("settings missing redirect URI")
	}
	if strings.Contains(string(page), "super-secret") {
		t.Fatalf("SSO client secret rendered back into HTML")
	}
	sso := a.app.ssoSettings(ctx)
	if !sso.Enabled || !sso.ClientSecretSaved || sso.Issuer != mock.server.URL || sso.ClientID != "console-client" || sso.AllowedDomains != "example.com" {
		t.Fatalf("stored SSO settings = %+v", sso)
	}

	// Login page offers the SSO button.
	anon := newBrowserClient(t)
	resp, body := clientGet(t, anon, a.url("/login"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Sign in with Mock SSO") {
		t.Fatalf("login page missing SSO button = %d", resp.StatusCode)
	}

	// Full browser redirect flow auto-provisions a read-only user and lands on next.
	resp, body = clientGet(t, anon, a.url("/sso/start?next=/machines"))
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/machines" || !strings.Contains(string(body), "Machines") {
		t.Fatalf("SSO login landing = %d path=%s %.1800s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	alice, err := a.store.GetUserByUsername(ctx, "alice")
	if err != nil || alice.Email != "alice@example.com" || alice.Role != RoleUser {
		t.Fatalf("auto-provisioned user = %+v err=%v", alice, err)
	}
	// A second SSO sign-in reuses the linked account.
	anon2 := newBrowserClient(t)
	resp, _ = clientGet(t, anon2, a.url("/sso/start?next=/jobs"))
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/jobs" {
		t.Fatalf("second SSO login = %d path=%s", resp.StatusCode, resp.Request.URL.Path)
	}
	users, _ := a.store.ListUsers(ctx)
	aliceCount := 0
	for _, u := range users {
		if u.Username == "alice" {
			aliceCount++
		}
	}
	if aliceCount != 1 {
		t.Fatalf("SSO created duplicate users: %+v", users)
	}

	// Disallowed email domain is rejected without creating a user.
	mock.setIdentity("sub-evil", "evil@outside.test", "evil")
	evilClient := newBrowserClient(t)
	resp, body = clientGet(t, evilClient, a.url("/sso/start?next=/machines"))
	if resp.Request.URL.Path != "/login" || !strings.Contains(string(body), "email domain is not allowed") {
		t.Fatalf("domain rejection landing = %d path=%s %.200s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	if _, err := a.store.GetUserByUsername(ctx, "evil"); err == nil {
		t.Fatal("disallowed domain user was created")
	}

	// Auto-provision off rejects unknown identity, but matches/link existing accounts by email.
	resp, page = a.postForm("/settings/sso", ssoFormValues(mock, true, map[string][]string{
		"sso_auto_provision": {"0"},
	}), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "SSO settings saved") {
		t.Fatalf("disable auto-provision = %d %.200s", resp.StatusCode, page)
	}
	mock.setIdentity("sub-charlie", "charlie@example.com", "charlie")
	charlieClient := newBrowserClient(t)
	resp, body = clientGet(t, charlieClient, a.url("/sso/start?next=/machines"))
	if resp.Request.URL.Path != "/login" || !strings.Contains(string(body), "No console account matches") {
		t.Fatalf("no-account rejection = %d path=%s %.200s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	hash, _ := hashPassword("charlie-password")
	charlie, err := a.store.CreateUser(ctx, "charlie", hash, RoleUser, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetUserEmail(ctx, charlie.ID, "charlie@example.com"); err != nil {
		t.Fatal(err)
	}
	charlieClient2 := newBrowserClient(t)
	resp, _ = clientGet(t, charlieClient2, a.url("/sso/start?next=/preferences"))
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/preferences" {
		t.Fatalf("email-linked SSO login = %d path=%s", resp.StatusCode, resp.Request.URL.Path)
	}

	// Bad state and bad signature are rejected cleanly.
	badStateClient := newBrowserClient(t)
	resp, body = clientGet(t, badStateClient, a.url("/sso/callback?state=bad&code=x"))
	if resp.Request.URL.Path != "/login" || !strings.Contains(string(body), "SSO sign-in response was invalid or expired") {
		t.Fatalf("bad state callback = %d path=%s %.200s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	mock.setIdentity("sub-sig", "sig@example.com", "sig")
	mock.setWrongKey(true)
	sigClient := newBrowserClient(t)
	resp, body = clientGet(t, sigClient, a.url("/sso/start?next=/machines"))
	if resp.Request.URL.Path != "/login" || !strings.Contains(string(body), "SSO sign-in could not be completed") {
		t.Fatalf("bad signature callback = %d path=%s %.200s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	mock.setWrongKey(false)

	// Disabling SSO removes the button and rejects start attempts.
	resp, page = a.postForm("/settings/sso", ssoFormValues(mock, false, nil), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "SSO settings saved") {
		t.Fatalf("disable SSO = %d %.200s", resp.StatusCode, page)
	}
	resp, body = clientGet(t, newBrowserClient(t), a.url("/login"))
	if strings.Contains(string(body), "Sign in with Mock SSO") {
		t.Fatal("SSO button still shown after disable")
	}
	resp, body = clientGet(t, newBrowserClient(t), a.url("/sso/start"))
	if resp.Request.URL.Path != "/login" || !strings.Contains(string(body), "Single sign-on is not enabled") {
		t.Fatalf("disabled SSO start = %d path=%s %.200s", resp.StatusCode, resp.Request.URL.Path, body)
	}
}

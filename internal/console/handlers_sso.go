package console

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	ssoCookieName = "dupliconsole_sso"
	ssoStateTTL   = 10 * time.Minute
)

type ssoSettingsView struct {
	Enabled           bool
	ProviderName      string
	Issuer            string
	ClientID          string
	ClientSecretSaved bool
	Scopes            string
	AllowedDomains    string
	AutoProvision     bool
	RedirectURI       string
}

func (s *Server) ssoSettings(ctx context.Context) ssoSettingsView {
	settings := ssoSettingsView{
		Enabled:        s.boolSetting(ctx, "sso.enabled"),
		ProviderName:   defaultString(s.stringSetting(ctx, "sso.provider_name"), "Single sign-on"),
		Issuer:         s.stringSetting(ctx, "sso.issuer"),
		ClientID:       s.stringSetting(ctx, "sso.client_id"),
		Scopes:         defaultString(s.stringSetting(ctx, "sso.scopes"), "openid email profile"),
		AllowedDomains: s.stringSetting(ctx, "sso.allowed_domains"),
		AutoProvision:  s.boolSetting(ctx, "sso.auto_provision"),
	}
	if secret, _ := s.getSecretSetting(ctx, "sso.client_secret"); secret != "" {
		settings.ClientSecretSaved = true
	}
	return settings
}

func (s *Server) ssoConfigured(ctx context.Context) bool {
	settings := s.ssoSettings(ctx)
	return settings.Enabled && strings.TrimSpace(settings.Issuer) != "" && strings.TrimSpace(settings.ClientID) != "" && settings.ClientSecretSaved
}

func validSSOIssuerURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http"
}

func normalizeDomainList(raw string) string {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\n'
	}) {
		part = strings.TrimPrefix(strings.TrimSpace(part), "@")
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return strings.Join(out, ", ")
}

func (s *Server) handleSSOSettings(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	enabled := r.PostForm.Get("sso_enabled") == "1"
	providerName := cleanField(r.PostForm.Get("sso_provider_name"), 80)
	if providerName == "" {
		providerName = "Single sign-on"
	}
	issuer := strings.TrimSpace(r.PostForm.Get("sso_issuer"))
	clientID := cleanField(r.PostForm.Get("sso_client_id"), 300)
	scopes := cleanField(r.PostForm.Get("sso_scopes"), 500)
	if scopes == "" {
		scopes = "openid email profile"
	}
	allowedDomains := normalizeDomainList(cleanField(r.PostForm.Get("sso_allowed_domains"), 1000))
	autoProvision := r.PostForm.Get("sso_auto_provision") == "1"
	secret := strings.TrimSpace(r.PostForm.Get("sso_client_secret"))
	existingSecret, _ := s.getSecretSetting(ctx, "sso.client_secret")
	hasOpenID := false
	for _, scope := range strings.Fields(scopes) {
		if scope == "openid" {
			hasOpenID = true
		}
	}
	if !hasOpenID || len(scopes) > 500 || len(providerName) > 80 {
		s.redirect(w, r, "/settings#sso", map[string][]string{"err": {"sso_invalid"}})
		return
	}
	if enabled {
		if !validSSOIssuerURL(issuer) || clientID == "" || (secret == "" && existingSecret == "") {
			s.redirect(w, r, "/settings#sso", map[string][]string{"err": {"sso_invalid"}})
			return
		}
	}
	now := time.Now().UTC()
	for k, v := range map[string]string{
		"sso.enabled":         boolText(enabled),
		"sso.provider_name":   providerName,
		"sso.issuer":          issuer,
		"sso.client_id":       clientID,
		"sso.scopes":          scopes,
		"sso.allowed_domains": allowedDomains,
		"sso.auto_provision":  boolText(autoProvision),
	} {
		if err := s.store.SetSetting(ctx, k, v); err != nil {
			s.pageLoadError(w, r, "save sso settings", err)
			return
		}
	}
	if secret != "" {
		if err := s.setSecretSetting(ctx, "sso.client_secret", secret); err != nil {
			s.pageLoadError(w, r, "save sso secret", err)
			return
		}
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "SSO settings updated", now)
	s.redirect(w, r, "/settings#sso", map[string][]string{"ok": {"sso_saved"}})
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func fetchOIDCDiscovery(ctx context.Context, issuer string) (oidcDiscovery, error) {
	var disc oidcDiscovery
	u := strings.TrimRight(strings.TrimSpace(issuer), "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return disc, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := outboundClient().Do(req)
	if err != nil {
		return disc, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return disc, fmt.Errorf("discovery returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return disc, err
	}
	if err := json.Unmarshal(body, &disc); err != nil {
		return disc, err
	}
	if disc.Issuer == "" || disc.AuthorizationEndpoint == "" || disc.TokenEndpoint == "" || disc.JWKSURI == "" {
		return disc, errors.New("discovery document is missing required endpoints")
	}
	if strings.TrimRight(disc.Issuer, "/") != strings.TrimRight(strings.TrimSpace(issuer), "/") {
		return disc, errors.New("discovery issuer does not match configured issuer")
	}
	for _, endpoint := range []string{disc.AuthorizationEndpoint, disc.TokenEndpoint, disc.JWKSURI} {
		parsed, perr := url.Parse(endpoint)
		if perr != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return disc, errors.New("invalid discovery endpoint")
		}
	}
	return disc, nil
}

type ssoLoginState struct {
	Next     string
	Nonce    string
	Verifier string
	Expires  time.Time
}

func randomURLToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) putSSOState(state ssoLoginState) string {
	id := randomURLToken(24)
	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	if s.ssoStates == nil {
		s.ssoStates = map[string]ssoLoginState{}
	}
	now := time.Now().UTC()
	for key, st := range s.ssoStates {
		if !st.Expires.After(now) {
			delete(s.ssoStates, key)
		}
	}
	if len(s.ssoStates) > 4096 {
		s.ssoStates = map[string]ssoLoginState{}
	}
	s.ssoStates[id] = state
	return id
}

func (s *Server) takeSSOState(id string) (ssoLoginState, bool) {
	if id == "" {
		return ssoLoginState{}, false
	}
	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	state, ok := s.ssoStates[id]
	if !ok {
		return ssoLoginState{}, false
	}
	delete(s.ssoStates, id)
	if !state.Expires.After(time.Now().UTC()) {
		return ssoLoginState{}, false
	}
	return state, true
}

func (s *Server) clearSSOCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: ssoCookieName, Value: "", Path: s.cookiePath(), MaxAge: -1, Expires: time.Unix(0, 0),
		HttpOnly: true, Secure: strings.HasPrefix(s.cfg.ExternalBase(r), "https://"), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.ssoConfigured(ctx) {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_disabled"}})
		return
	}
	settings := s.ssoSettings(ctx)
	next := safeNext(r.URL.Query().Get("next"))
	disc, err := fetchOIDCDiscovery(ctx, settings.Issuer)
	if err != nil {
		s.log.Warn("sso discovery failed", "err", err)
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_discovery"}})
		return
	}
	nonce := randomURLToken(24)
	verifier := randomURLToken(32)
	challengeBytes := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	stateID := s.putSSOState(ssoLoginState{Next: next, Nonce: nonce, Verifier: verifier, Expires: time.Now().UTC().Add(ssoStateTTL)})
	http.SetCookie(w, &http.Cookie{
		Name: ssoCookieName, Value: stateID, Path: s.cookiePath(), MaxAge: int(ssoStateTTL.Seconds()),
		Expires: time.Now().UTC().Add(ssoStateTTL), HttpOnly: true,
		Secure: strings.HasPrefix(s.cfg.ExternalBase(r), "https://"), SameSite: http.SameSiteLaxMode,
	})
	authURL, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_failed"}})
		return
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", settings.ClientID)
	q.Set("redirect_uri", s.cfg.ExternalBase(r)+"/sso/callback")
	q.Set("scope", settings.Scopes)
	q.Set("state", stateID)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

func (s *Server) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.ssoConfigured(ctx) {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_disabled"}})
		return
	}
	settings := s.ssoSettings(ctx)
	stateID := strings.TrimSpace(r.URL.Query().Get("state"))
	cookie, cerr := r.Cookie(ssoCookieName)
	s.clearSSOCookie(w, r)
	if stateID == "" || cerr != nil || cookie.Value == "" || cookie.Value != stateID {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_state"}})
		return
	}
	state, ok := s.takeSSOState(stateID)
	if !ok {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_state"}})
		return
	}
	if errCode := strings.TrimSpace(r.URL.Query().Get("error")); errCode != "" {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_denied"}})
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_state"}})
		return
	}
	disc, err := fetchOIDCDiscovery(ctx, settings.Issuer)
	if err != nil {
		s.log.Warn("sso discovery failed", "err", err)
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_discovery"}})
		return
	}
	secret, _ := s.getSecretSetting(ctx, "sso.client_secret")
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.cfg.ExternalBase(r)+"/sso/callback")
	form.Set("client_id", settings.ClientID)
	form.Set("client_secret", secret)
	form.Set("code_verifier", state.Verifier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, bytes.NewBufferString(form.Encode()))
	if err != nil {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_failed"}})
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := outboundClient().Do(req)
	if err != nil {
		s.log.Warn("sso token exchange failed", "err", err)
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_failed"}})
		return
	}
	defer resp.Body.Close()
	tokenBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.log.Warn("sso token endpoint rejected code", "status", resp.StatusCode)
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_failed"}})
		return
	}
	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(tokenBody, &tokenResp); err != nil || tokenResp.IDToken == "" {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_failed"}})
		return
	}
	claims, err := verifySSOIDToken(ctx, disc, settings.ClientID, tokenResp.IDToken, state.Nonce, time.Now().UTC())
	if err != nil {
		s.log.Warn("sso id token rejected", "err", err)
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_failed"}})
		return
	}
	email := strings.ToLower(strings.TrimSpace(claimString(claims, "email")))
	if allowed := parseDomainList(settings.AllowedDomains); len(allowed) > 0 {
		domain := ""
		if _, d, ok := strings.Cut(email, "@"); ok {
			domain = strings.ToLower(strings.TrimSpace(d))
		}
		if !allowed[domain] {
			s.redirect(w, r, "/login", map[string][]string{"err": {"sso_domain"}})
			return
		}
	}
	now := time.Now().UTC()
	user, err := s.store.ResolveSSOUser(ctx, disc.Issuer, claimString(claims, "sub"), email,
		claimString(claims, "preferred_username"), claimBool(claims, "email_verified"), settings.AutoProvision, now)
	switch {
	case errors.Is(err, ErrSSOUserNotFound):
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_no_account"}})
		return
	case err != nil:
		s.log.Warn("sso user resolution failed", "err", err)
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_failed"}})
		return
	}
	if !user.Active() {
		s.redirect(w, r, "/login", map[string][]string{"err": {"sso_user_disabled"}})
		return
	}
	next := safeNext(state.Next)
	if next == "/" {
		if prefs, err := s.store.GetUserPreferences(ctx, user.ID); err == nil {
			next = landingPath(prefs.Landing)
		}
	}
	pending, err := s.beginLoginOrTwoFactor(w, r, user, next, " signed in with SSO", now)
	if err != nil {
		http.Error(w, "could not start sign-in", http.StatusInternalServerError)
		return
	}
	if pending {
		return
	}
	s.finishLogin(w, r, user, next, " signed in with SSO", now)
}

func parseDomainList(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\n'
	}) {
		if part = strings.TrimPrefix(strings.TrimSpace(part), "@"); part != "" {
			out[part] = true
		}
	}
	return out
}

func claimBool(claims map[string]any, key string) bool {
	v, ok := claims[key].(bool)
	return ok && v
}

func claimString(claims map[string]any, key string) string {
	if v, ok := claims[key].(string); ok {
		return v
	}
	return ""
}

func claimAudienceContains(claims map[string]any, want string) bool {
	switch aud := claims["aud"].(type) {
	case string:
		return aud == want
	case []any:
		for _, item := range aud {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func claimNumeric(claims map[string]any, key string) (int64, bool) {
	switch v := claims[key].(type) {
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case int64:
		return v, true
	}
	return 0, false
}

var ssoSignatureAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.EdDSA,
}

func fetchSSOJWKS(ctx context.Context, jwksURI string) (jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return set, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := outboundClient().Do(req)
	if err != nil {
		return set, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return set, fmt.Errorf("jwks returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return set, err
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return set, err
	}
	return set, nil
}

func verifySSOIDToken(ctx context.Context, disc oidcDiscovery, clientID, rawToken, nonce string, now time.Time) (map[string]any, error) {
	jws, err := jose.ParseSigned(rawToken, ssoSignatureAlgorithms)
	if err != nil {
		return nil, err
	}
	if len(jws.Signatures) == 0 {
		return nil, errors.New("id_token has no signature")
	}
	set, err := fetchSSOJWKS(ctx, disc.JWKSURI)
	if err != nil {
		return nil, err
	}
	kid := jws.Signatures[0].Header.KeyID
	var key *jose.JSONWebKey
	for i := range set.Keys {
		if kid == "" || set.Keys[i].KeyID == kid {
			key = &set.Keys[i]
			break
		}
	}
	if key == nil {
		return nil, errors.New("id_token signing key not found")
	}
	payload, err := jws.Verify(key.Key)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return nil, err
	}
	if iss := claimString(claims, "iss"); strings.TrimRight(iss, "/") != strings.TrimRight(disc.Issuer, "/") {
		return nil, errors.New("id_token issuer mismatch")
	}
	if !claimAudienceContains(claims, clientID) {
		return nil, errors.New("id_token audience mismatch")
	}
	exp, ok := claimNumeric(claims, "exp")
	if !ok || exp+60 < now.Unix() {
		return nil, errors.New("id_token expired")
	}
	if nbf, ok := claimNumeric(claims, "nbf"); ok && nbf-60 > now.Unix() {
		return nil, errors.New("id_token not yet valid")
	}
	if n := claimString(claims, "nonce"); n != nonce {
		return nil, errors.New("id_token nonce mismatch")
	}
	if claimString(claims, "sub") == "" {
		return nil, errors.New("id_token subject missing")
	}
	return claims, nil
}

func (s *Server) loginPageSSO(ctx context.Context, page *loginPage) {
	settings := s.ssoSettings(ctx)
	if settings.Enabled && settings.ClientSecretSaved && settings.Issuer != "" && settings.ClientID != "" {
		page.SSOEnabled = true
		page.SSOProvider = defaultString(settings.ProviderName, "Single sign-on")
	}
}

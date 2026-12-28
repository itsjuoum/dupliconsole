package console

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	webauthnRegistrationTTL = 5 * time.Minute
	maxWebAuthnCredentials  = 10
)

type webauthnRegistration struct {
	UserID  int64
	Name    string
	Session webauthn.SessionData
	Expires time.Time
}

type webauthnUser struct {
	user        User
	credentials []webauthn.Credential
}

func (u webauthnUser) WebAuthnID() []byte {
	sum := sha256.Sum256([]byte("dupliconsole-user:" + strconv.FormatInt(u.user.ID, 10)))
	return sum[:]
}

func (u webauthnUser) WebAuthnName() string        { return u.user.Username }
func (u webauthnUser) WebAuthnDisplayName() string { return u.user.Username }
func (u webauthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

func webauthnForBase(base string) (*webauthn.WebAuthn, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("invalid public base URL for WebAuthn")
	}
	host := u.Hostname()
	host = strings.ToLower(host)
	if u.Scheme != "https" && !(u.Scheme == "http" && host == "localhost") {
		return nil, errors.New("WebAuthn requires HTTPS or localhost")
	}
	if net.ParseIP(host) != nil {
		return nil, errors.New("WebAuthn requires a hostname, not an IP address")
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: "DupliConsole",
		RPID:          host,
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
	})
}

func (s *Server) webauthnForRequest(r *http.Request) (*webauthn.WebAuthn, error) {
	return webauthnForBase(s.cfg.ExternalBase(r))
}

func (s *Server) loadWebAuthnUser(ctx context.Context, u User) (webauthnUser, error) {
	stored, err := s.store.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return webauthnUser{}, err
	}
	creds := make([]webauthn.Credential, 0, len(stored))
	for _, item := range stored {
		creds = append(creds, item.Credential)
	}
	return webauthnUser{user: u, credentials: creds}, nil
}

func (s *Server) putWebAuthnRegistration(userID int64, reg webauthnRegistration) {
	s.webauthnRegMu.Lock()
	defer s.webauthnRegMu.Unlock()
	if s.webauthnRegistrations == nil {
		s.webauthnRegistrations = map[int64]webauthnRegistration{}
	}
	for id, item := range s.webauthnRegistrations {
		if !item.Expires.After(time.Now().UTC()) {
			delete(s.webauthnRegistrations, id)
		}
	}
	s.webauthnRegistrations[userID] = reg
}

func (s *Server) takeWebAuthnRegistration(userID int64) (webauthnRegistration, bool) {
	s.webauthnRegMu.Lock()
	defer s.webauthnRegMu.Unlock()
	reg, ok := s.webauthnRegistrations[userID]
	delete(s.webauthnRegistrations, userID)
	if !ok || !reg.Expires.After(time.Now().UTC()) {
		return webauthnRegistration{}, false
	}
	return reg, true
}

func writeJSONStatus(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request, sess Session) {
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	name := cleanField(body.Name, 80)
	if name == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_name"})
		return
	}
	ctx := r.Context()
	user, err := s.store.GetUser(ctx, sess.UserID)
	if err != nil || !user.Active() {
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	if stored, err := s.store.ListWebAuthnCredentials(ctx, user.ID); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	} else if len(stored) >= maxWebAuthnCredentials {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_limit"})
		return
	}
	wa, err := s.webauthnForRequest(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_unavailable"})
		return
	}
	wuser, err := s.loadWebAuthnUser(ctx, user)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	creation, session, err := wa.BeginRegistration(wuser,
		webauthn.WithExclusions(webauthn.Credentials(wuser.credentials).CredentialDescriptors()),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()),
	)
	if err != nil {
		s.log.Warn("webauthn registration begin failed", "err", err)
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	s.putWebAuthnRegistration(user.ID, webauthnRegistration{
		UserID: user.ID, Name: name, Session: *session, Expires: time.Now().UTC().Add(webauthnRegistrationTTL),
	})
	writeJSONStatus(w, http.StatusOK, creation)
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	reg, ok := s.takeWebAuthnRegistration(sess.UserID)
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "twofa_expired"})
		return
	}
	user, err := s.store.GetUser(ctx, sess.UserID)
	if err != nil || !user.Active() {
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	wa, err := s.webauthnForRequest(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_unavailable"})
		return
	}
	wuser, err := s.loadWebAuthnUser(ctx, user)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	credential, err := wa.FinishRegistration(wuser, reg.Session, r)
	if err != nil {
		s.log.Warn("webauthn registration finish failed", "err", err)
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	now := time.Now().UTC()
	if err := s.store.AddWebAuthnCredential(ctx, user.ID, reg.Name, *credential, now); err != nil {
		s.log.Warn("save webauthn credential failed", "err", err)
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", user.Username+" added passkey or security key: "+reg.Name, now)
	writeJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "name": reg.Name})
}

func (s *Server) handleWebAuthnDelete(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	id := strings.TrimSpace(r.PostForm.Get("credential_id"))
	if id == "" {
		s.redirect(w, r, "/preferences", map[string][]string{"err": {"webauthn_failed"}})
		return
	}
	removed, err := s.store.DeleteWebAuthnCredential(ctx, sess.UserID, id)
	if err != nil {
		s.pageLoadError(w, r, "delete webauthn credential", err)
		return
	}
	if removed {
		_ = s.store.AddEvent(ctx, "info", "security", "", sess.Username+" removed a passkey or security key", time.Now().UTC())
	}
	s.redirect(w, r, "/preferences", map[string][]string{"ok": {"webauthn_removed"}})
}

func (s *Server) handleTwoFactorWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	hasAdmin, _ := s.store.HasAdmin(r.Context())
	if !hasAdmin {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "twofa_expired"})
		return
	}
	id, state, ok := s.pendingTwoFA(r)
	if !ok {
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "twofa_expired"})
		return
	}
	ctx := r.Context()
	user, err := s.store.GetUser(ctx, state.UserID)
	if err != nil || !user.Active() {
		_, _ = s.takeTwoFAState(id)
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "twofa_expired"})
		return
	}
	wa, err := s.webauthnForRequest(r)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_unavailable"})
		return
	}
	wuser, err := s.loadWebAuthnUser(ctx, user)
	if err != nil || len(wuser.credentials) == 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	assertion, session, err := wa.BeginLogin(wuser, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		s.log.Warn("webauthn login begin failed", "err", err)
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	if !s.updateTwoFAState(id, func(st *twoFAState) { st.WebAuthnSession = session }) {
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "twofa_expired"})
		return
	}
	writeJSONStatus(w, http.StatusOK, assertion)
}

func (s *Server) handleTwoFactorWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	hasAdmin, _ := s.store.HasAdmin(r.Context())
	if !hasAdmin {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "twofa_expired"})
		return
	}
	id, state, ok := s.pendingTwoFA(r)
	if !ok || state.WebAuthnSession == nil {
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "twofa_failed"})
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()
	key := clientLimitKey(r, s.cfg)
	if !s.limiter.allowed(key, now) {
		writeJSONStatus(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "twofa_rate"})
		return
	}
	clearChallenge := func() {
		s.updateTwoFAState(id, func(st *twoFAState) { st.WebAuthnSession = nil })
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		clearChallenge()
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		clearChallenge()
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	user, err := s.store.GetUser(ctx, state.UserID)
	if err != nil || !user.Active() {
		_, _ = s.takeTwoFAState(id)
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "twofa_expired"})
		return
	}
	wa, err := s.webauthnForRequest(r)
	if err != nil {
		clearChallenge()
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "webauthn_unavailable"})
		return
	}
	wuser, err := s.loadWebAuthnUser(ctx, user)
	if err != nil {
		clearChallenge()
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	credential, err := wa.ValidateLogin(wuser, *state.WebAuthnSession, parsed)
	if err != nil {
		clearChallenge()
		s.limiter.fail(key, now)
		s.log.Warn("webauthn login validation failed", "user", user.Username, "err", err)
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	if err := s.store.UpdateWebAuthnCredential(ctx, user.ID, *credential, now); err != nil {
		clearChallenge()
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	if _, ok := s.takeTwoFAState(id); !ok {
		s.clearTwoFACookie(w, r)
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "twofa_expired"})
		return
	}
	s.clearTwoFACookie(w, r)
	s.limiter.reset(key)
	event := state.Event
	if event == "" {
		event = " signed in"
	}
	if err := s.establishLoginSession(w, r, user, event+" with a passkey or security key", now); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "webauthn_failed"})
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"ok": true, "redirect": s.cfg.PublicURL(r, safeNext(state.Next))})
}

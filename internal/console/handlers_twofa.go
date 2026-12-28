package console

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	qrcode "github.com/skip2/go-qrcode"
)

const (
	twoFACookieName = "dupliconsole_2fa"
	twoFAStateTTL   = 5 * time.Minute
)

type twoFAState struct {
	UserID          int64
	Username        string
	Next            string
	Event           string
	Expires         time.Time
	WebAuthnSession *webauthn.SessionData
}

type twoFactorPage struct {
	basePage
	Username        string
	TOTPEnabled     bool
	WebAuthnEnabled bool
}

func (s *Server) setTwoFACookie(w http.ResponseWriter, r *http.Request, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: twoFACookieName, Value: value, Path: s.cookiePath(), MaxAge: int(time.Until(expires).Seconds()),
		Expires: expires, HttpOnly: true, Secure: strings.HasPrefix(s.cfg.ExternalBase(r), "https://"), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearTwoFACookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: twoFACookieName, Value: "", Path: s.cookiePath(), MaxAge: -1, Expires: time.Unix(0, 0),
		HttpOnly: true, Secure: strings.HasPrefix(s.cfg.ExternalBase(r), "https://"), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) putTwoFAState(state twoFAState) string {
	id := randomURLToken(24)
	s.twoFAMu.Lock()
	defer s.twoFAMu.Unlock()
	if s.twoFAStates == nil {
		s.twoFAStates = map[string]twoFAState{}
	}
	now := time.Now().UTC()
	for key, st := range s.twoFAStates {
		if !st.Expires.After(now) {
			delete(s.twoFAStates, key)
		}
	}
	if len(s.twoFAStates) > 4096 {
		s.twoFAStates = map[string]twoFAState{}
	}
	s.twoFAStates[id] = state
	return id
}

func (s *Server) getTwoFAState(id string) (twoFAState, bool) {
	if id == "" {
		return twoFAState{}, false
	}
	s.twoFAMu.Lock()
	defer s.twoFAMu.Unlock()
	state, ok := s.twoFAStates[id]
	if !ok {
		return twoFAState{}, false
	}
	if !state.Expires.After(time.Now().UTC()) {
		delete(s.twoFAStates, id)
		return twoFAState{}, false
	}
	return state, true
}

func (s *Server) updateTwoFAState(id string, fn func(*twoFAState)) bool {
	if id == "" {
		return false
	}
	s.twoFAMu.Lock()
	defer s.twoFAMu.Unlock()
	state, ok := s.twoFAStates[id]
	if !ok || !state.Expires.After(time.Now().UTC()) {
		delete(s.twoFAStates, id)
		return false
	}
	fn(&state)
	s.twoFAStates[id] = state
	return true
}

func (s *Server) takeTwoFAState(id string) (twoFAState, bool) {
	if id == "" {
		return twoFAState{}, false
	}
	s.twoFAMu.Lock()
	defer s.twoFAMu.Unlock()
	state, ok := s.twoFAStates[id]
	delete(s.twoFAStates, id)
	if !ok || !state.Expires.After(time.Now().UTC()) {
		return twoFAState{}, false
	}
	return state, true
}

func (s *Server) pendingTwoFA(r *http.Request) (string, twoFAState, bool) {
	c, err := r.Cookie(twoFACookieName)
	if err != nil || c.Value == "" {
		return "", twoFAState{}, false
	}
	state, ok := s.getTwoFAState(c.Value)
	return c.Value, state, ok
}

func (s *Server) clearPendingTwoFA(w http.ResponseWriter, r *http.Request) (twoFAState, bool) {
	if c, err := r.Cookie(twoFACookieName); err == nil && c.Value != "" {
		state, ok := s.takeTwoFAState(c.Value)
		s.clearTwoFACookie(w, r)
		return state, ok
	}
	s.clearTwoFACookie(w, r)
	return twoFAState{}, false
}

func (s *Server) beginLoginOrTwoFactor(w http.ResponseWriter, r *http.Request, user User, next, event string, now time.Time) (bool, error) {
	has, err := s.store.HasSecondFactor(r.Context(), user.ID)
	if err != nil {
		return false, err
	}
	if !has {
		return false, nil
	}
	id := s.putTwoFAState(twoFAState{
		UserID: user.ID, Username: user.Username, Next: safeNext(next), Event: event, Expires: now.Add(twoFAStateTTL),
	})
	s.setTwoFACookie(w, r, id, now.Add(twoFAStateTTL))
	s.redirect(w, r, "/login/2fa", nil)
	return true, nil
}

func (s *Server) establishLoginSession(w http.ResponseWriter, r *http.Request, user User, event string, now time.Time) error {
	ctx := r.Context()
	_ = s.store.SetUserLastLogin(ctx, user.ID, now)
	if _, err := s.startSession(w, r, user); err != nil {
		return err
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", user.Username+event, now)
	s.broker.Publish()
	return nil
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, user User, next, event string, now time.Time) {
	if err := s.establishLoginSession(w, r, user, event, now); err != nil {
		http.Error(w, "could not start session", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, s.cfg.PublicURL(r, safeNext(next)), http.StatusSeeOther)
}

func (s *Server) twoFactorPage(r *http.Request, state twoFAState, errMsg string) twoFactorPage {
	page := twoFactorPage{basePage: s.newAuthBase(r, "Two-factor authentication"), Username: state.Username}
	page.Error = errMsg
	ctx := r.Context()
	if _, enabled, _, err := s.store.GetTOTP(ctx, state.UserID); err == nil && enabled {
		page.TOTPEnabled = true
	}
	if creds, err := s.store.ListWebAuthnCredentials(ctx, state.UserID); err == nil && len(creds) > 0 {
		page.WebAuthnEnabled = true
	}
	return page
}

func (s *Server) handleTwoFactorGet(w http.ResponseWriter, r *http.Request) {
	hasAdmin, _ := s.store.HasAdmin(r.Context())
	if !hasAdmin {
		http.Redirect(w, r, s.cfg.PublicURL(r, "/setup"), http.StatusSeeOther)
		return
	}
	_, state, ok := s.pendingTwoFA(r)
	if !ok {
		s.clearTwoFACookie(w, r)
		s.redirect(w, r, "/login", map[string][]string{"err": {"twofa_expired"}})
		return
	}
	page := s.twoFactorPage(r, state, "")
	if code := strings.TrimSpace(r.URL.Query().Get("err")); code != "" {
		page.Error = defaultString(errorText[code], "Verification failed.")
	}
	s.render(w, r, "login_2fa.html", page)
}

func (s *Server) handleTwoFactorPost(w http.ResponseWriter, r *http.Request) {
	hasAdmin, _ := s.store.HasAdmin(r.Context())
	if !hasAdmin {
		http.Redirect(w, r, s.cfg.PublicURL(r, "/setup"), http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id, state, ok := s.pendingTwoFA(r)
	if !ok {
		s.clearTwoFACookie(w, r)
		s.redirect(w, r, "/login", map[string][]string{"err": {"twofa_expired"}})
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()
	key := clientLimitKey(r, s.cfg)
	page := s.twoFactorPage(r, state, "")
	if !s.limiter.allowed(key, now) {
		page.Error = "Too many sign-in attempts. Wait a few minutes before trying again."
		s.renderStatus(w, r, http.StatusTooManyRequests, "login_2fa.html", page)
		return
	}
	user, err := s.store.GetUser(ctx, state.UserID)
	if err != nil || !user.Active() {
		_, _ = s.takeTwoFAState(id)
		s.clearTwoFACookie(w, r)
		s.redirect(w, r, "/login", map[string][]string{"err": {"twofa_expired"}})
		return
	}
	code := strings.TrimSpace(r.PostForm.Get("code"))
	verified := false
	usedRecovery := false
	if encrypted, enabled, _, err := s.store.GetTOTP(ctx, user.ID); err == nil && enabled && encrypted != "" {
		if secret, derr := decryptWithStore(ctx, s.store, encrypted); derr == nil {
			if step, valid := verifyTOTPCode(secret, code, now); valid {
				if consumed, cerr := s.store.ConsumeTOTPStep(ctx, user.ID, step); cerr == nil && consumed {
					verified = true
				}
			}
		}
	}
	if !verified && code != "" {
		if matched, err := s.store.UseRecoveryCode(ctx, user.ID, recoveryCodeHash(code), now); err == nil && matched {
			verified = true
			usedRecovery = true
		}
	}
	if !verified {
		s.limiter.fail(key, now)
		page.Error = "That authentication code is not correct."
		s.renderStatus(w, r, http.StatusUnauthorized, "login_2fa.html", page)
		return
	}
	if _, ok := s.takeTwoFAState(id); !ok {
		s.clearTwoFACookie(w, r)
		s.redirect(w, r, "/login", map[string][]string{"err": {"twofa_expired"}})
		return
	}
	s.clearTwoFACookie(w, r)
	s.limiter.reset(key)
	event := state.Event
	if usedRecovery {
		event += " using a recovery code"
	}
	s.finishLogin(w, r, user, state.Next, event, now)
}

func (s *Server) handleTwoFactorCancel(w http.ResponseWriter, r *http.Request) {
	s.clearPendingTwoFA(w, r)
	s.redirect(w, r, "/login", nil)
}

func (s *Server) handleTOTPBegin(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	if _, enabled, _, err := s.store.GetTOTP(ctx, sess.UserID); err == nil && enabled {
		s.redirect(w, r, "/preferences", map[string][]string{"err": {"totp_already_enabled"}})
		return
	}
	secret, err := generateTOTPSecret()
	if err != nil {
		s.pageLoadError(w, r, "generate TOTP secret", err)
		return
	}
	encrypted, err := encryptWithStore(ctx, s.store, secret)
	if err != nil {
		s.pageLoadError(w, r, "store TOTP secret", err)
		return
	}
	if err := s.store.SaveTOTPPending(ctx, sess.UserID, encrypted); err != nil {
		s.pageLoadError(w, r, "save TOTP secret", err)
		return
	}
	s.redirect(w, r, "/preferences#security", nil)
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	encrypted, enabled, _, err := s.store.GetTOTP(ctx, sess.UserID)
	if err != nil {
		s.pageLoadError(w, r, "load TOTP secret", err)
		return
	}
	if enabled || encrypted == "" {
		s.redirect(w, r, "/preferences", map[string][]string{"err": {"totp_not_pending"}})
		return
	}
	secret, err := decryptWithStore(ctx, s.store, encrypted)
	if err != nil {
		s.pageLoadError(w, r, "decrypt TOTP secret", err)
		return
	}
	step, ok := verifyTOTPCode(secret, r.PostForm.Get("code"), now)
	if !ok {
		s.redirect(w, r, "/preferences", map[string][]string{"err": {"totp_invalid"}})
		return
	}
	if err := s.store.EnableTOTP(ctx, sess.UserID, encrypted, step); err != nil {
		s.pageLoadError(w, r, "enable TOTP", err)
		return
	}
	codes, hashes, err := generateRecoveryCodes()
	if err != nil {
		s.pageLoadError(w, r, "generate recovery codes", err)
		return
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, sess.UserID, hashes, now); err != nil {
		s.pageLoadError(w, r, "store recovery codes", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", sess.Username+" enabled authenticator app 2FA", now)
	reveal := s.putReveal(strings.Join(codes, "\n"), "Recovery codes", now)
	s.redirect(w, r, "/preferences", map[string][]string{"reveal": {reveal}, "ok": {"twofa_enabled"}})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	if err := s.store.DisableTOTP(ctx, sess.UserID); err != nil {
		s.pageLoadError(w, r, "disable TOTP", err)
		return
	}
	_ = s.store.AddEvent(ctx, "warning", "security", "", sess.Username+" disabled authenticator app 2FA", time.Now().UTC())
	s.redirect(w, r, "/preferences", map[string][]string{"ok": {"twofa_disabled"}})
}

func (s *Server) handleTOTPQR(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionFromCtx(r)
	encrypted, _, _, err := s.store.GetTOTP(ctx, sess.UserID)
	if err != nil || encrypted == "" {
		http.NotFound(w, r)
		return
	}
	secret, err := decryptWithStore(ctx, s.store, encrypted)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	uri := totpURI("DupliConsole", sess.Username, secret)
	png, err := qrcode.Encode(uri, qrcode.Medium, 220)
	if err != nil {
		http.Error(w, "could not generate QR code", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

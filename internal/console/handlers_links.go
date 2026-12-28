package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleLinks(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	base := s.cfg.ExternalBase(r)
	tokens, err := s.store.ListEnrollmentTokens(ctx)
	if err != nil {
		s.pageLoadError(w, r, "registration links", err)
		return
	}
	page := linksPage{basePage: s.newBasePage(r, "Registration Links", "links", false)}
	names := map[int64]string{}
	if configs, err := s.store.ListBackupConfigs(ctx, false); err == nil && !s.boolSetting(ctx, "security.confidential") {
		for _, cfg := range configs {
			if cfg.Status == ConfigSubmitted {
				page.Configs = append(page.Configs, cfg)
				names[cfg.ID] = cfg.Name
			}
		}
	}
	for _, t := range tokens {
		v := linkView{EnrollmentToken: t, ModeLabel: "Auto-enroll", CanRevoke: t.RevokedAt == nil, ConfigIDs: map[int64]bool{}}
		ids, _ := s.store.LinkConfigIDs(ctx, t.ID)
		var linked []string
		for _, id := range ids {
			v.ConfigIDs[id] = true
			if name := names[id]; name != "" {
				linked = append(linked, name)
			}
		}
		v.ConfigNames = strings.Join(linked, ", ")
		if t.RequiresApproval {
			v.ModeLabel = "Requires approval"
		}
		if t.MaxUses == 0 {
			v.UsesLabel = fmt.Sprintf("Unlimited · %d used", t.Uses)
		} else {
			v.UsesLabel = fmt.Sprintf("%d / %d used", t.Uses, t.MaxUses)
		}
		switch {
		case t.RevokedAt != nil:
			v.Status, v.StatusClass = "Revoked", "muted"
		case t.Expired(now):
			v.Status, v.StatusClass = "Expired", "muted"
		case t.Exhausted():
			if t.MaxUses == 1 {
				v.Status, v.StatusClass = "Used", "muted"
			} else {
				v.Status, v.StatusClass = "Exhausted", "warning"
			}
		default:
			v.Status, v.StatusClass = "Active", "success"
		}
		if t.Encrypted != "" {
			if token, err := s.decryptSetting(ctx, t.Encrypted); err == nil && token != "" {
				v.URL = base + "/remotecontrol/register?enrollment_token=" + url.QueryEscape(token)
			}
		}
		page.Links = append(page.Links, v)
	}
	if id := r.URL.Query().Get("reveal"); id != "" {
		if rev, ok := s.takeReveal(id, now); ok {
			page.NewLinkURL = rev.URL
			page.NewLinkLabel = rev.Label
		} else {
			page.Notice = ""
			page.Error = "The one-time link display expired or was already viewed. The link is still listed below if it was stored."
		}
	}
	s.render(w, r, "links.html", page)
}

func (s *Server) handleLinkCreate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	label := cleanField(r.PostForm.Get("label"), 80)
	if label == "" {
		s.redirect(w, r, "/links", map[string][]string{"err": {"token_label"}})
		return
	}
	hours, err := strconv.Atoi(r.PostForm.Get("expiry_hours"))
	if err != nil || hours < 1 || hours > 8760 {
		s.redirect(w, r, "/links", map[string][]string{"err": {"link_expiry"}})
		return
	}
	maxUses, err := strconv.Atoi(defaultString(r.PostForm.Get("max_uses"), "0"))
	if err != nil || maxUses < 0 || maxUses > 100000 {
		s.redirect(w, r, "/links", map[string][]string{"err": {"link_uses"}})
		return
	}
	requiresApproval := r.PostForm.Get("requires_approval") == "1"
	configIDs, err := parseConfigIDs(r)
	if err != nil {
		s.redirect(w, r, "/links", map[string][]string{"err": {"config_invalid"}})
		return
	}
	if s.boolSetting(ctx, "security.confidential") && len(configIDs) > 0 {
		s.redirect(w, r, "/links", map[string][]string{"err": {"confidential_unavailable"}})
		return
	}
	if err := validateAssignableConfigs(ctx, s.store, configIDs); err != nil {
		s.redirect(w, r, "/links", map[string][]string{"err": {"config_invalid"}})
		return
	}
	token := newEnrollmentToken()
	enc, err := s.encryptSetting(ctx, token)
	if err != nil {
		http.Error(w, "could not encrypt link", http.StatusInternalServerError)
		return
	}
	link, err := s.store.CreateEnrollmentLink(ctx, EnrollmentLink{
		Label: label, TokenHash: sha256Hex(token), Prefix: tokenPrefix(token), Encrypted: enc,
		RequiresApproval: requiresApproval, MaxUses: maxUses, Now: now, Expires: now.Add(time.Duration(hours) * time.Hour),
	})
	if err != nil {
		http.Error(w, "could not create registration link", http.StatusInternalServerError)
		return
	}
	if err := s.store.ReplaceLinkConfigs(ctx, link.ID, configIDs); err != nil {
		http.Error(w, "could not save link configurations", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", fmt.Sprintf("Registration link created: %s", label), now)
	linkURL := s.cfg.ExternalBase(r) + "/remotecontrol/register?enrollment_token=" + url.QueryEscape(token)
	reveal := s.putReveal(linkURL, link.Label, now)
	s.redirect(w, r, "/links", map[string][]string{"reveal": {reveal}, "ok": {"link_created"}})
}

func (s *Server) handleLinkRevoke(w http.ResponseWriter, r *http.Request, _ Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/links", map[string][]string{"err": {"not_found"}})
		return
	}
	now := time.Now().UTC()
	if err := s.store.RevokeEnrollmentToken(r.Context(), id, now); err == ErrNotFound {
		s.redirect(w, r, "/links", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		http.Error(w, "could not revoke registration link", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(r.Context(), "info", "security", "", "Registration link revoked", now)
	s.redirect(w, r, "/links", map[string][]string{"ok": {"link_revoked"}})
}

func (s *Server) handleLinkPreload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	t, err := s.store.GetEnrollmentToken(ctx, id)
	if err != nil || t.Encrypted == "" {
		http.NotFound(w, r)
		return
	}
	token, err := s.decryptSetting(ctx, t.Encrypted)
	if err != nil || token == "" {
		http.NotFound(w, r)
		return
	}
	linkURL := s.cfg.ExternalBase(r) + "/remotecontrol/register?enrollment_token=" + url.QueryEscape(token)
	preload := map[string]any{
		"args": map[string]any{
			"agent": []string{"--agent-registration-url=" + linkURL},
		},
	}
	raw, err := json.MarshalIndent(preload, "", "  ")
	if err != nil {
		http.Error(w, "could not build preload.json", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "preload-"+t.Label+".json"))
	_, _ = w.Write(append(raw, '\n'))
}

func (s *Server) handleLinkConfigs(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.confidentialGuard(w, r) {
		return
	}
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/links", map[string][]string{"err": {"not_found"}})
		return
	}
	if _, err := s.store.GetEnrollmentToken(ctx, id); err != nil {
		s.redirect(w, r, "/links", map[string][]string{"err": {"not_found"}})
		return
	}
	ids, err := parseConfigIDs(r)
	if err != nil {
		s.redirect(w, r, "/links", map[string][]string{"err": {"config_invalid"}})
		return
	}
	if err := validateAssignableConfigs(ctx, s.store, ids); err != nil {
		s.redirect(w, r, "/links", map[string][]string{"err": {"config_invalid"}})
		return
	}
	if err := s.store.ReplaceLinkConfigs(ctx, id, ids); err != nil {
		http.Error(w, "could not save link configurations", http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, "/links", map[string][]string{"ok": {"link_configs"}})
}

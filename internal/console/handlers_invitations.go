package console

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleInvitationCreate(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	email := strings.TrimSpace(r.PostForm.Get("email"))
	if email != "" {
		recips, err := parseRecipients(email)
		if err != nil || len(recips) != 1 {
			s.redirect(w, r, "/users", map[string][]string{"err": {"invitation_email"}})
			return
		}
		email = recips[0]
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	if username != "" && !usernamePattern.MatchString(username) {
		s.redirect(w, r, "/users", map[string][]string{"err": {"invitation_username"}})
		return
	}
	role := r.PostForm.Get("role")
	if role != RoleAdmin && role != RoleUser {
		role = RoleUser
	}
	hours, err := strconv.Atoi(defaultString(strings.TrimSpace(r.PostForm.Get("expiry_hours")), "72"))
	if err != nil || hours < 1 || hours > 720 {
		s.redirect(w, r, "/users", map[string][]string{"err": {"invitation_expiry"}})
		return
	}
	now := time.Now().UTC()
	raw := "dti_" + newSessionToken()
	prefix := tokenPrefix(raw)
	inv := Invitation{
		Email: email, Username: username, Role: role, TokenPrefix: prefix,
		CreatedBy: sess.UserID, ExpiresAt: now.Add(time.Duration(hours) * time.Hour),
	}
	if role == RoleUser {
		for _, g := range normalizeGrantValues(r.PostForm["groups"]) {
			inv.Grants = append(inv.Grants, UserGrant{Scope: "group", Value: g})
		}
		for _, m := range normalizeGrantValues(r.PostForm["machines"]) {
			inv.Grants = append(inv.Grants, UserGrant{Scope: "machine", Value: m})
		}
		inv.BackupGrants = parseBackupGrantForm(r.PostForm["backups"])
		for _, id := range parseTeamMemberIDs(r.PostForm["teams"]) {
			if _, err := s.store.GetTeam(ctx, id); err == nil {
				inv.Teams = append(inv.Teams, id)
			}
		}
	}
	created, err := s.store.CreateInvitation(ctx, inv, sha256Hex(raw), now)
	if err != nil {
		http.Error(w, "could not create invitation", http.StatusInternalServerError)
		return
	}
	link := s.cfg.ExternalBase(r) + "/invite/" + raw
	label := email
	if label == "" {
		label = defaultString(username, "Invitation")
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", fmt.Sprintf("Invitation created: %s (%s)", label, created.Role), now)
	if email != "" && s.cfg.SMTP.Configured() {
		n := s.notificationSettings(ctx)
		n.SMTPTo = email
		msg := notificationPayload{
			Event: "invitation", Severity: "info", Title: "You are invited to DupliConsole",
			Detail:    "Open this link to create your account: " + link + "\n\nThis invitation expires " + created.ExpiresAt.UTC().Format(time.RFC3339) + ".",
			Timestamp: now,
		}
		if err := s.sendEmail(ctx, n, msg); err != nil {
			s.log.Warn("send invitation email", "email", email, "err", err)
		}
	}
	reveal := s.putReveal(link, label, now)
	s.redirect(w, r, "/users", map[string][]string{"reveal_invite": {reveal}, "ok": {"invitation_created"}})
}

func (s *Server) handleInvitationRevoke(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/users", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.store.RevokeInvitation(ctx, id, time.Now().UTC()); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/users", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		http.Error(w, "could not revoke invitation", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Invitation revoked", time.Now().UTC())
	s.redirect(w, r, "/users", map[string][]string{"ok": {"invitation_revoked"}})
}

func (s *Server) inviteUnavailable(w http.ResponseWriter, r *http.Request, status int, title, message string) {
	page := invitePage{basePage: s.newAuthBase(r, title)}
	page.Error = message
	s.renderStatus(w, r, status, "invite.html", page)
}

func (s *Server) handleInviteGet(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	inv, err := s.store.InvitationByTokenHash(ctx, sha256Hex(r.PathValue("token")))
	if err != nil {
		s.inviteUnavailable(w, r, http.StatusNotFound, "Invitation unavailable", "That invitation link is not valid.")
		return
	}
	switch {
	case inv.RevokedAt != nil || inv.AcceptedAt != nil:
		s.inviteUnavailable(w, r, http.StatusGone, "Invitation unavailable", "That invitation was already used or revoked.")
		return
	case !inv.ExpiresAt.After(now):
		s.inviteUnavailable(w, r, http.StatusGone, "Invitation expired", "That invitation has expired. Ask an administrator for a new link.")
		return
	}
	username := inv.Username
	if username == "" && inv.Email != "" {
		local, _, _ := strings.Cut(inv.Email, "@")
		local = strings.ToLower(local)
		if usernamePattern.MatchString(local) {
			username = local
		}
	}
	page := invitePage{basePage: s.newAuthBase(r, "Accept invitation"), Invite: inv, Username: username, Token: r.PathValue("token")}
	s.render(w, r, "invite.html", page)
}

func (s *Server) handleInvitePost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	inv, err := s.store.InvitationByTokenHash(ctx, sha256Hex(r.PathValue("token")))
	if err != nil || inv.RevokedAt != nil || inv.AcceptedAt != nil {
		s.inviteUnavailable(w, r, http.StatusGone, "Invitation unavailable", "That invitation was already used or revoked.")
		return
	}
	if !inv.ExpiresAt.After(now) {
		s.inviteUnavailable(w, r, http.StatusGone, "Invitation expired", "That invitation has expired. Ask an administrator for a new link.")
		return
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	confirm := r.PostForm.Get("confirm_password")
	page := invitePage{basePage: s.newAuthBase(r, "Accept invitation"), Invite: inv, Username: username, Token: r.PathValue("token")}
	fail := func(status int, message string) {
		page.Error = message
		s.renderStatus(w, r, status, "invite.html", page)
	}
	if !usernamePattern.MatchString(username) {
		fail(http.StatusBadRequest, "Usernames use 2–64 letters, digits, dots, dashes or underscores.")
		return
	}
	if len(password) < 10 || len(password) > 256 {
		fail(http.StatusBadRequest, "Use a password of at least 10 characters.")
		return
	}
	if password != confirm {
		fail(http.StatusBadRequest, "The passwords do not match.")
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		fail(http.StatusBadRequest, "Use a password of at least 10 characters.")
		return
	}
	user, err := s.store.AcceptInvitation(ctx, inv.ID, username, hash, now)
	switch {
	case errors.Is(err, ErrUserTaken):
		fail(http.StatusConflict, "That username is already in use. Choose another.")
		return
	case errors.Is(err, ErrInviteExpired):
		s.inviteUnavailable(w, r, http.StatusGone, "Invitation expired", "That invitation has expired. Ask an administrator for a new link.")
		return
	case errors.Is(err, ErrInviteInvalid):
		s.inviteUnavailable(w, r, http.StatusGone, "Invitation unavailable", "That invitation was already used or revoked.")
		return
	case err != nil:
		http.Error(w, "could not create account", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "User accepted invitation: "+user.Username, now)
	s.redirect(w, r, "/login", map[string][]string{"ok": {"account_created"}})
}

func buildInvitationViews(invs []Invitation, teams []Team, now time.Time) []invitationView {
	teamNames := map[int64]string{}
	for _, t := range teams {
		teamNames[t.ID] = t.Name
	}
	out := make([]invitationView, 0, len(invs))
	for _, inv := range invs {
		v := invitationView{
			ID: inv.ID, Email: inv.Email, Username: inv.Username, Role: inv.Role, TokenPrefix: inv.TokenPrefix,
			CreatedAt: inv.CreatedAt, ExpiresAt: inv.ExpiresAt, AcceptedAt: inv.AcceptedAt, RevokedAt: inv.RevokedAt,
		}
		switch {
		case inv.AcceptedAt != nil:
			v.Status, v.StatusClass = "Accepted", "success"
		case inv.RevokedAt != nil:
			v.Status, v.StatusClass = "Revoked", "muted"
		case !inv.ExpiresAt.After(now):
			v.Status, v.StatusClass = "Expired", "muted"
		default:
			v.Status, v.StatusClass = "Pending", "info"
		}
		gs, ms := 0, 0
		for _, g := range inv.Grants {
			if g.Scope == "group" {
				gs++
			} else if g.Scope == "machine" {
				ms++
			}
		}
		var parts []string
		if inv.Role == RoleAdmin {
			parts = append(parts, "Administrator access")
		} else if gs == 0 && ms == 0 && len(inv.Teams) == 0 && len(inv.BackupGrants) == 0 {
			parts = append(parts, "All machines")
		} else {
			if gs > 0 || ms > 0 || len(inv.BackupGrants) > 0 {
				parts = append(parts, fmt.Sprintf("%d groups, %d machines, %d backups", gs, ms, len(inv.BackupGrants)))
			}
			for _, id := range inv.Teams {
				if name := teamNames[id]; name != "" {
					parts = append(parts, "team "+name)
				}
			}
		}
		v.GrantSummary = strings.Join(parts, " · ")
		out = append(out, v)
	}
	return out
}

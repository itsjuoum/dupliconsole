package console

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$`)

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		s.pageLoadError(w, r, "users", err)
		return
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.pageLoadError(w, r, "users machines", err)
		return
	}
	groupsSet := map[string]bool{}
	for _, m := range machines {
		if g := strings.TrimSpace(m.GroupName); g != "" {
			groupsSet[g] = true
		}
	}
	teams, err := s.store.ListTeams(ctx)
	if err != nil {
		s.pageLoadError(w, r, "users teams", err)
		return
	}
	invitations, err := s.store.ListInvitations(ctx)
	if err != nil {
		s.pageLoadError(w, r, "users invitations", err)
		return
	}
	now := time.Now().UTC()
	page := usersPage{
		basePage: s.newBasePage(r, "Users", "users", false), Machines: machines, Teams: teams,
		BackupOptions: s.backupGrantOptions(ctx),
		Invitations:   buildInvitationViews(invitations, teams, now),
	}
	for g := range groupsSet {
		page.Groups = append(page.Groups, g)
	}
	sort.Strings(page.Groups)
	sess := sessionFromCtx(r)
	for _, u := range users {
		directGrants, err := s.store.ListUserGrants(ctx, u.ID)
		if err != nil {
			s.pageLoadError(w, r, "user grants", err)
			return
		}
		effectiveGrants, err := s.store.ListEffectiveUserGrants(ctx, u.ID)
		if err != nil {
			s.pageLoadError(w, r, "effective user grants", err)
			return
		}
		teamNames, _ := s.store.UserTeamNames(ctx, u.ID)
		directBackupGrants, _ := s.store.ListUserBackupGrants(ctx, u.ID)
		effectiveBackupGrants, _ := s.store.ListEffectiveUserBackupGrants(ctx, u.ID)
		v := userAdminView{
			User: u, IsSelf: u.ID == sess.UserID, IsAdminRole: u.IsAdmin(),
			GrantedGroups: map[string]bool{}, GrantedMachines: map[string]bool{}, GrantedBackups: map[string]bool{},
			Status: "Active", StatusClass: "success", Teams: teamNames,
		}
		for _, g := range directBackupGrants {
			v.GrantedBackups[backupGrantFormValue(g)] = true
		}
		if !u.Active() {
			v.Status, v.StatusClass = "Disabled", "muted"
		}
		for _, g := range directGrants {
			if g.Scope == "group" {
				v.GrantedGroups[g.Value] = true
			} else if g.Scope == "machine" {
				v.GrantedMachines[g.Value] = true
			}
		}
		var gs, ms int
		for _, g := range effectiveGrants {
			if g.Scope == "group" {
				gs++
			} else if g.Scope == "machine" {
				ms++
			}
		}
		switch {
		case u.IsAdmin():
			v.GrantSummary = "All machines"
		case gs == 0 && ms == 0 && len(effectiveBackupGrants) == 0:
			v.GrantSummary = "All machines (unrestricted)"
		default:
			v.GrantSummary = fmt.Sprintf("%d groups, %d machines, %d backups", gs, ms, len(effectiveBackupGrants))
		}
		page.Users = append(page.Users, v)
	}
	if id := r.URL.Query().Get("reveal_invite"); id != "" {
		if rev, ok := s.takeReveal(id, now); ok {
			page.NewInviteURL = rev.URL
			page.NewInviteLabel = rev.Label
		} else {
			page.Notice = ""
			page.Error = "The one-time invitation link display expired or was already viewed. Create another invitation if you did not copy it."
		}
	}
	s.render(w, r, "users.html", page)
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	username := strings.TrimSpace(r.PostForm.Get("username"))
	if !usernamePattern.MatchString(username) {
		s.redirect(w, r, "/users", map[string][]string{"err": {"user_invalid"}})
		return
	}
	password := r.PostForm.Get("password")
	if len(password) < 10 || len(password) > 256 {
		s.redirect(w, r, "/users", map[string][]string{"err": {"user_password"}})
		return
	}
	role := r.PostForm.Get("role")
	if role != RoleAdmin && role != RoleUser {
		role = RoleUser
	}
	hash, err := hashPassword(password)
	if err != nil {
		s.redirect(w, r, "/users", map[string][]string{"err": {"user_password"}})
		return
	}
	now := time.Now().UTC()
	user, err := s.store.CreateUser(ctx, username, hash, role, now)
	if errors.Is(err, ErrUserTaken) {
		s.redirect(w, r, "/users", map[string][]string{"err": {"user_taken"}})
		return
	}
	if err != nil {
		http.Error(w, "could not create user", http.StatusInternalServerError)
		return
	}
	if email := strings.ToLower(strings.TrimSpace(r.PostForm.Get("email"))); email != "" {
		if recips, err := parseRecipients(email); err != nil || len(recips) != 1 {
			_ = s.store.DeleteUser(ctx, user.ID, sess.UserID)
			s.redirect(w, r, "/users", map[string][]string{"err": {"user_email"}})
			return
		}
		if err := s.store.SetUserEmail(ctx, user.ID, email); err != nil {
			http.Error(w, "could not save user email", http.StatusInternalServerError)
			return
		}
	}
	if role == RoleUser {
		if err := s.store.SetUserGrants(ctx, user.ID, r.PostForm["groups"], r.PostForm["machines"]); err != nil {
			http.Error(w, "could not save user access", http.StatusInternalServerError)
			return
		}
		if err := s.store.SetUserBackupGrants(ctx, user.ID, parseBackupGrantForm(r.PostForm["backups"])); err != nil {
			http.Error(w, "could not save user backup access", http.StatusInternalServerError)
			return
		}
	} else {
		_ = s.store.SetUserBackupGrants(ctx, user.ID, nil)
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", fmt.Sprintf("User created: %s (%s)", user.Username, user.Role), now)
	s.redirect(w, r, "/users", map[string][]string{"ok": {"user_created"}})
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/users", map[string][]string{"err": {"not_found"}})
		return
	}
	user, err := s.store.GetUser(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/users", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		http.Error(w, "could not load user", http.StatusInternalServerError)
		return
	}
	role := r.PostForm.Get("role")
	if role != RoleAdmin && role != RoleUser {
		role = RoleUser
	}
	var newHash string
	if pw := r.PostForm.Get("password"); pw != "" {
		if len(pw) < 10 || len(pw) > 256 {
			s.redirect(w, r, "/users", map[string][]string{"err": {"user_password"}})
			return
		}
		newHash, err = hashPassword(pw)
		if err != nil {
			s.redirect(w, r, "/users", map[string][]string{"err": {"user_password"}})
			return
		}
	}
	disabled := r.PostForm.Get("enabled") != "1"
	err = s.store.UpdateUser(ctx, id, role, disabled, sess.UserID)
	switch {
	case errors.Is(err, ErrLastAdmin):
		s.redirect(w, r, "/users", map[string][]string{"err": {"user_last_admin"}})
		return
	case err != nil && strings.Contains(err.Error(), "your own") || errors.Is(err, ErrLastAdmin):
		s.redirect(w, r, "/users", map[string][]string{"err": {"user_self"}})
		return
	case err != nil:
		http.Error(w, "could not update user", http.StatusInternalServerError)
		return
	}
	if vals, provided := r.PostForm["email"]; provided {
		email := ""
		if len(vals) > 0 {
			email = strings.ToLower(strings.TrimSpace(vals[0]))
		}
		if email != "" {
			if recips, err := parseRecipients(email); err != nil || len(recips) != 1 {
				s.redirect(w, r, "/users", map[string][]string{"err": {"user_email"}})
				return
			}
		}
		if err := s.store.SetUserEmail(ctx, id, email); err != nil {
			http.Error(w, "could not save user email", http.StatusInternalServerError)
			return
		}
	}
	if role == RoleUser {
		if err := s.store.SetUserGrants(ctx, id, r.PostForm["groups"], r.PostForm["machines"]); err != nil {
			http.Error(w, "could not save user access", http.StatusInternalServerError)
			return
		}
		if err := s.store.SetUserBackupGrants(ctx, id, parseBackupGrantForm(r.PostForm["backups"])); err != nil {
			http.Error(w, "could not save user backup access", http.StatusInternalServerError)
			return
		}
	} else {
		if err := s.store.SetUserGrants(ctx, id, nil, nil); err != nil {
			http.Error(w, "could not clear user access", http.StatusInternalServerError)
			return
		}
		if err := s.store.SetUserBackupGrants(ctx, id, nil); err != nil {
			http.Error(w, "could not clear user backup access", http.StatusInternalServerError)
			return
		}
	}
	if newHash != "" {
		if err := s.store.UpdateUserPassword(ctx, id, newHash); err != nil {
			http.Error(w, "could not update password", http.StatusInternalServerError)
			return
		}
		if id != sess.UserID {
			_ = s.store.DeleteUserSessions(ctx, id)
		}
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "User updated: "+user.Username, time.Now().UTC())
	s.redirect(w, r, "/users", map[string][]string{"ok": {"user_updated"}})
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/users", map[string][]string{"err": {"not_found"}})
		return
	}
	user, err := s.store.GetUser(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/users", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		http.Error(w, "could not load user", http.StatusInternalServerError)
		return
	}
	err = s.store.DeleteUser(ctx, id, sess.UserID)
	switch {
	case errors.Is(err, ErrLastAdmin):
		s.redirect(w, r, "/users", map[string][]string{"err": {"user_last_admin"}})
		return
	case err != nil && strings.Contains(err.Error(), "your own"):
		s.redirect(w, r, "/users", map[string][]string{"err": {"user_self"}})
		return
	case err != nil:
		http.Error(w, "could not delete user", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "User deleted: "+user.Username, time.Now().UTC())
	s.redirect(w, r, "/users", map[string][]string{"ok": {"user_deleted"}})
}

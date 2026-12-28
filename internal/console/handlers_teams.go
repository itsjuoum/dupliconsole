package console

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type teamAdminView struct {
	Team
	Members         map[int64]bool
	GrantedGroups   map[string]bool
	GrantedMachines map[string]bool
	MemberNames     string
	GrantSummary    string
	GrantedBackups  map[string]bool
}

type teamsPage struct {
	basePage
	Teams         []teamAdminView
	Users         []User
	Groups        []string
	Machines      []Machine
	BackupOptions []backupGrantOption
}

func parseTeamMemberIDs(values []string) []int64 {
	var out []int64
	seen := map[int64]bool{}
	for _, raw := range values {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err == nil && id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func (s *Server) handleTeams(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		s.pageLoadError(w, r, "teams users", err)
		return
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.pageLoadError(w, r, "teams machines", err)
		return
	}
	teams, err := s.store.ListTeams(ctx)
	if err != nil {
		s.pageLoadError(w, r, "teams", err)
		return
	}
	groupsSet := map[string]bool{}
	for _, m := range machines {
		if g := strings.TrimSpace(m.GroupName); g != "" {
			groupsSet[g] = true
		}
	}
	page := teamsPage{basePage: s.newBasePage(r, "Teams", "teams", false), Users: users, Machines: machines, BackupOptions: s.backupGrantOptions(ctx)}
	for g := range groupsSet {
		page.Groups = append(page.Groups, g)
	}
	sort.Strings(page.Groups)
	userNames := map[int64]string{}
	for _, u := range users {
		userNames[u.ID] = u.Username
	}
	for _, team := range teams {
		memberIDs, err := s.store.TeamMemberIDs(ctx, team.ID)
		if err != nil {
			s.pageLoadError(w, r, "team members", err)
			return
		}
		grants, err := s.store.TeamGrants(ctx, team.ID)
		if err != nil {
			s.pageLoadError(w, r, "team grants", err)
			return
		}
		backupGrants, err := s.store.ListTeamBackupGrants(ctx, team.ID)
		if err != nil {
			s.pageLoadError(w, r, "team backup grants", err)
			return
		}
		v := teamAdminView{Team: team, Members: map[int64]bool{}, GrantedGroups: map[string]bool{}, GrantedMachines: map[string]bool{}, GrantedBackups: map[string]bool{}}
		for _, g := range backupGrants {
			v.GrantedBackups[backupGrantFormValue(g)] = true
		}
		var names []string
		for _, id := range memberIDs {
			v.Members[id] = true
			if name := userNames[id]; name != "" {
				names = append(names, name)
			}
		}
		v.MemberNames = strings.Join(names, ", ")
		var gs, ms int
		for _, g := range grants {
			if g.Scope == "group" {
				v.GrantedGroups[g.Value] = true
				gs++
			} else if g.Scope == "machine" {
				v.GrantedMachines[g.Value] = true
				ms++
			}
		}
		switch {
		case gs == 0 && ms == 0 && len(backupGrants) == 0:
			v.GrantSummary = "No additional restrictions (members use their own access or see all when unrestricted)"
		default:
			v.GrantSummary = fmt.Sprintf("%d groups, %d machines, %d backups", gs, ms, len(backupGrants))
		}
		page.Teams = append(page.Teams, v)
	}
	s.render(w, r, "teams.html", page)
}

func (s *Server) handleTeamCreate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	name := cleanField(r.PostForm.Get("name"), 80)
	if name == "" {
		s.redirect(w, r, "/teams", map[string][]string{"err": {"team_invalid"}})
		return
	}
	team, err := s.store.CreateTeam(ctx, name, time.Now().UTC())
	if errors.Is(err, ErrTeamTaken) {
		s.redirect(w, r, "/teams", map[string][]string{"err": {"team_taken"}})
		return
	}
	if err != nil {
		s.redirect(w, r, "/teams", map[string][]string{"err": {"team_invalid"}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Team created: "+team.Name, time.Now().UTC())
	s.redirect(w, r, "/teams", map[string][]string{"ok": {"team_created"}})
}

func (s *Server) handleTeamUpdate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/teams", map[string][]string{"err": {"not_found"}})
		return
	}
	name := cleanField(r.PostForm.Get("name"), 80)
	if name == "" {
		s.redirect(w, r, "/teams", map[string][]string{"err": {"team_invalid"}})
		return
	}
	err = s.store.UpdateTeam(ctx, id, name, parseTeamMemberIDs(r.PostForm["members"]), r.PostForm["groups"], r.PostForm["machines"])
	if err == nil {
		err = s.store.SetTeamBackupGrants(ctx, id, parseBackupGrantForm(r.PostForm["backups"]))
	}
	switch {
	case errors.Is(err, ErrTeamTaken):
		s.redirect(w, r, "/teams", map[string][]string{"err": {"team_taken"}})
		return
	case errors.Is(err, ErrNotFound):
		s.redirect(w, r, "/teams", map[string][]string{"err": {"not_found"}})
		return
	case err != nil:
		s.redirect(w, r, "/teams", map[string][]string{"err": {"team_invalid"}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Team updated: "+name, time.Now().UTC())
	s.redirect(w, r, "/teams", map[string][]string{"ok": {"team_updated"}})
}

func (s *Server) handleTeamDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/teams", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.store.DeleteTeam(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/teams", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		http.Error(w, "could not delete team", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Team deleted", time.Now().UTC())
	s.redirect(w, r, "/teams", map[string][]string{"ok": {"team_deleted"}})
}

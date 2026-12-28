package console

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

func buildOrganizationViews(orgs []Organization, counts map[string]int, currentID string) []organizationView {
	byParent := map[string][]Organization{}
	names := map[string]string{}
	for _, o := range orgs {
		names[o.ID] = o.Name
		byParent[o.ParentID] = append(byParent[o.ParentID], o)
	}
	for parent := range byParent {
		sort.SliceStable(byParent[parent], func(i, j int) bool {
			return strings.ToLower(byParent[parent][i].Name) < strings.ToLower(byParent[parent][j].Name)
		})
	}
	seen := map[string]bool{}
	var out []organizationView
	var visit func(parent string, depth int)
	visit = func(parent string, depth int) {
		for _, o := range byParent[parent] {
			if seen[o.ID] {
				continue
			}
			seen[o.ID] = true
			label := o.Name
			if depth > 0 {
				label = strings.Repeat("— ", depth) + o.Name
			}
			out = append(out, organizationView{
				ID: o.ID, Name: o.Name, ParentID: o.ParentID, ParentName: names[o.ParentID],
				Label: label, Depth: depth, MachineCount: counts[o.ID], IsRoot: o.ID == DefaultOrganizationID,
				IsCurrent: o.ID == currentID, CreatedAt: o.CreatedAt,
			})
			visit(o.ID, depth+1)
		}
	}
	visit("", 0)
	// Orphans or cycles stay visible instead of disappearing from the admin list.
	for _, o := range orgs {
		if !seen[o.ID] {
			out = append(out, organizationView{
				ID: o.ID, Name: o.Name, ParentID: o.ParentID, ParentName: names[o.ParentID],
				Label: o.Name, MachineCount: counts[o.ID], IsRoot: o.ID == DefaultOrganizationID,
				IsCurrent: o.ID == currentID, CreatedAt: o.CreatedAt,
			})
		}
	}
	return out
}

func (s *Server) handleOrganizations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgs, err := s.store.ListOrganizations(ctx)
	if err != nil {
		s.pageLoadError(w, r, "organizations", err)
		return
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.pageLoadError(w, r, "organization machines", err)
		return
	}
	counts := map[string]int{}
	for _, m := range machines {
		counts[machineOrganizationID(m)]++
	}
	viewer := viewerFromCtx(r)
	page := organizationsPage{
		basePage:      s.newBasePage(r, "Organizations", "organizations", false),
		Organizations: buildOrganizationViews(orgs, counts, viewer.OrganizationID),
	}
	s.render(w, r, "organizations.html", page)
}

func (s *Server) handleOrganizationCreate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	name := cleanField(r.PostForm.Get("name"), 80)
	if name == "" {
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_name"}})
		return
	}
	parentID := strings.TrimSpace(r.PostForm.Get("parent_id"))
	if parentID == "" {
		parentID = DefaultOrganizationID
	}
	org, err := s.store.CreateOrganization(ctx, name, parentID, time.Now().UTC())
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_parent"}})
		return
	}
	if err != nil {
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_name"}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", fmt.Sprintf("Organization created: %s", org.Name), time.Now().UTC())
	s.redirect(w, r, "/organizations", map[string][]string{"ok": {"organization_created"}})
}

func (s *Server) handleOrganizationUpdate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	existing, err := s.store.GetOrganization(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_not_found"}})
		return
	}
	if err != nil {
		http.Error(w, "could not load organization", http.StatusInternalServerError)
		return
	}
	name := cleanField(r.PostForm.Get("name"), 80)
	if name == "" {
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_name"}})
		return
	}
	if err := s.store.UpdateOrganization(ctx, id, name, existing.ParentID); err != nil {
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_cycle"}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", fmt.Sprintf("Organization updated: %s", name), time.Now().UTC())
	s.redirect(w, r, "/organizations", map[string][]string{"ok": {"organization_updated"}})
}

func (s *Server) handleOrganizationDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	err := s.store.DeleteOrganization(ctx, id)
	switch {
	case errors.Is(err, ErrOrganizationRoot):
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_root"}})
		return
	case errors.Is(err, ErrOrganizationInUse):
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_in_use"}})
		return
	case errors.Is(err, ErrNotFound):
		s.redirect(w, r, "/organizations", map[string][]string{"err": {"organization_not_found"}})
		return
	case err != nil:
		http.Error(w, "could not delete organization", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "Organization deleted: "+id, time.Now().UTC())
	s.redirect(w, r, "/organizations", map[string][]string{"ok": {"organization_deleted"}})
}

func (s *Server) handleOrganizationSwitch(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	orgID := strings.TrimSpace(r.PostForm.Get("org_id"))
	if orgID == "" {
		orgID = DefaultOrganizationID
	}
	if _, err := s.store.GetOrganization(ctx, orgID); err != nil {
		s.redirect(w, r, "/", map[string][]string{"err": {"organization_not_found"}})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     orgCookieName,
		Value:    orgID,
		Path:     s.cookiePath(),
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.ExternalBase(r), "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	s.redirect(w, r, "/", nil)
}

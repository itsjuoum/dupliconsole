package console

import (
	"context"
	"net/http"
	"sort"
	"strings"
)

type integrationOrgBase struct {
	list       []Organization
	byID       map[string]Organization
	keyOrg     Organization
	keyOrgID   string
	keySubtree map[string]bool
	children   map[string][]Organization
}

func (s *Server) loadIntegrationOrgBase(ctx context.Context, w http.ResponseWriter, key APIKey) (integrationOrgBase, bool) {
	list, err := s.store.ListOrganizations(ctx)
	if err != nil {
		writeIntegrationError(w, http.StatusInternalServerError, "could not load organizations")
		return integrationOrgBase{}, false
	}
	base := integrationOrgBase{list: list, byID: map[string]Organization{}, children: map[string][]Organization{}}
	for _, o := range list {
		base.byID[o.ID] = o
		base.children[o.ParentID] = append(base.children[o.ParentID], o)
	}
	for parent := range base.children {
		sort.SliceStable(base.children[parent], func(i, j int) bool {
			return strings.ToLower(base.children[parent][i].Name) < strings.ToLower(base.children[parent][j].Name)
		})
	}
	base.keyOrgID = strings.TrimSpace(key.OrganizationID)
	if base.keyOrgID == "" || base.byID[base.keyOrgID].ID == "" {
		base.keyOrgID = DefaultOrganizationID
	}
	base.keyOrg = base.byID[base.keyOrgID]
	base.keySubtree = integrationSubtreeSet(base, base.keyOrgID)
	return base, true
}

func integrationSubtreeSet(base integrationOrgBase, rootID string) map[string]bool {
	out := map[string]bool{}
	var visit func(string)
	visit = func(id string) {
		if out[id] || base.byID[id].ID == "" {
			return
		}
		out[id] = true
		for _, child := range base.children[id] {
			visit(child.ID)
		}
	}
	visit(rootID)
	return out
}

func (base integrationOrgBase) rootID(orgID string) string {
	seen := map[string]bool{}
	for orgID != "" && !seen[orgID] {
		seen[orgID] = true
		o, ok := base.byID[orgID]
		if !ok || o.ParentID == "" {
			return orgID
		}
		orgID = o.ParentID
	}
	return DefaultOrganizationID
}

func (base integrationOrgBase) orgObject(orgID string) map[string]any {
	if orgID == "" {
		orgID = DefaultOrganizationID
	}
	o := base.byID[orgID]
	name := o.Name
	if name == "" {
		name = "DupliConsole"
	}
	return map[string]any{"id": orgID, "name": name, "rootOrganizationId": base.rootID(orgID)}
}

// listScope applies organizationId/includeSubOrganizations for list endpoints.
func (base integrationOrgBase) listScope(w http.ResponseWriter, r *http.Request) (map[string]bool, bool) {
	target := base.keyOrgID
	if raw := strings.TrimSpace(r.URL.Query().Get("organizationId")); raw != "" {
		if !base.keySubtree[raw] || base.byID[raw].ID == "" {
			writeIntegrationError(w, http.StatusNotFound, "organization not found")
			return nil, false
		}
		target = raw
	}
	includeSub := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("includeSubOrganizations")), "true") ||
		r.URL.Query().Get("includeSubOrganizations") == "1"
	if includeSub {
		return integrationSubtreeSet(base, target), true
	}
	return map[string]bool{target: true}, true
}

func (base integrationOrgBase) machineOrg(m Machine) (string, string) {
	id := machineOrganizationID(m)
	if id == "" {
		id = DefaultOrganizationID
	}
	o := base.byID[id]
	name := o.Name
	if name == "" {
		name = "DupliConsole"
	}
	return id, name
}

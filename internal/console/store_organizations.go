package console

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"
)

type Organization struct {
	ID        string
	Name      string
	ParentID  string
	CreatedAt time.Time
}

var ErrOrganizationInUse = errors.New("organization has child organizations or machines")
var ErrOrganizationCycle = errors.New("organization parent would create a cycle")
var ErrOrganizationRoot = errors.New("the root organization cannot be removed")

const orgCols = `id, name, parent_id, created_at`

func scanOrganization(sc interface{ Scan(...any) error }) (Organization, error) {
	var o Organization
	var created string
	err := sc.Scan(&o.ID, &o.Name, &o.ParentID, &created)
	if err != nil {
		return o, err
	}
	o.CreatedAt = parseTime(created)
	return o, nil
}

func (s *Store) ListOrganizations(ctx context.Context) ([]Organization, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+orgCols+` FROM organizations ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Organization
	for rows.Next() {
		o, err := scanOrganization(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) GetOrganization(ctx context.Context, id string) (Organization, error) {
	o, err := scanOrganization(s.db.QueryRowContext(ctx, `SELECT `+orgCols+` FROM organizations WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return o, ErrNotFound
	}
	return o, err
}

func (s *Store) CreateOrganization(ctx context.Context, name, parentID string, now time.Time) (Organization, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Organization{}, errors.New("organization name is required")
	}
	parentID = strings.TrimSpace(parentID)
	if parentID == "" {
		parentID = DefaultOrganizationID
	}
	if _, err := s.GetOrganization(ctx, parentID); err != nil {
		return Organization{}, err
	}
	o := Organization{ID: "org_" + newRandomID(10), Name: clipRunes(name, 80), ParentID: parentID, CreatedAt: now.UTC()}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO organizations(id, name, parent_id, created_at) VALUES(?, ?, ?, ?)`,
		o.ID, o.Name, o.ParentID, nowText(o.CreatedAt)); err != nil {
		return Organization{}, err
	}
	return o, nil
}

func (s *Store) UpdateOrganization(ctx context.Context, id, name, parentID string) error {
	if _, err := s.GetOrganization(ctx, id); err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("organization name is required")
	}
	if id == DefaultOrganizationID {
		parentID = ""
	}
	parentID = strings.TrimSpace(parentID)
	if parentID != "" {
		if parentID == id {
			return ErrOrganizationCycle
		}
		if _, err := s.GetOrganization(ctx, parentID); err != nil {
			return err
		}
		orgs, err := s.ListOrganizations(ctx)
		if err != nil {
			return err
		}
		for _, desc := range organizationSubtree(orgs, id) {
			if desc == parentID {
				return ErrOrganizationCycle
			}
		}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE organizations SET name = ?, parent_id = ? WHERE id = ?`, clipRunes(name, 80), parentID, id)
	return err
}

func (s *Store) DeleteOrganization(ctx context.Context, id string) error {
	if id == DefaultOrganizationID {
		return ErrOrganizationRoot
	}
	if _, err := s.GetOrganization(ctx, id); err != nil {
		return err
	}
	var children, machines int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM organizations WHERE parent_id = ?`, id).Scan(&children); err != nil {
		return err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM machines WHERE organization_id = ?`, id).Scan(&machines); err != nil {
		return err
	}
	if children > 0 || machines > 0 {
		return ErrOrganizationInUse
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM organizations WHERE id = ?`, id)
	return err
}

func organizationSubtree(orgs []Organization, rootID string) []string {
	children := map[string][]string{}
	for _, o := range orgs {
		children[o.ParentID] = append(children[o.ParentID], o.ID)
	}
	for parent := range children {
		sort.Strings(children[parent])
	}
	seen := map[string]bool{}
	var out []string
	var visit func(string)
	visit = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
		for _, child := range children[id] {
			visit(child)
		}
	}
	visit(rootID)
	return out
}

func (s *Store) OrganizationSubtreeIDs(ctx context.Context, rootID string) ([]string, error) {
	orgs, err := s.ListOrganizations(ctx)
	if err != nil {
		return nil, err
	}
	return organizationSubtree(orgs, rootID), nil
}

func organizationRootID(orgs []Organization, id string) string {
	byID := map[string]Organization{}
	for _, o := range orgs {
		byID[o.ID] = o
	}
	seen := map[string]bool{}
	for id != "" && !seen[id] {
		seen[id] = true
		o, ok := byID[id]
		if !ok || o.ParentID == "" {
			return id
		}
		id = o.ParentID
	}
	return DefaultOrganizationID
}

func (s *Store) OrganizationContext(ctx context.Context, id string) (Organization, string, error) {
	orgs, err := s.ListOrganizations(ctx)
	if err != nil {
		return Organization{}, "", err
	}
	if strings.TrimSpace(id) == "" {
		id = DefaultOrganizationID
	}
	for _, o := range orgs {
		if o.ID == id {
			return o, organizationRootID(orgs, id), nil
		}
	}
	return Organization{}, "", ErrNotFound
}

func (s *Store) SetMachineOrganization(ctx context.Context, machineID, organizationID string) error {
	organizationID = strings.TrimSpace(organizationID)
	if organizationID == "" {
		organizationID = DefaultOrganizationID
	}
	if _, err := s.GetOrganization(ctx, organizationID); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE machines SET organization_id = ? WHERE id = ?`, organizationID, machineID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

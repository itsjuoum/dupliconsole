package console

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrTeamTaken = errors.New("team name is already in use")

type Team struct {
	ID        int64
	Name      string
	CreatedAt time.Time
}

func scanTeam(sc interface{ Scan(...any) error }) (Team, error) {
	var t Team
	var created string
	err := sc.Scan(&t.ID, &t.Name, &created)
	if err != nil {
		return t, err
	}
	t.CreatedAt = parseTime(created)
	return t, nil
}

func (s *Store) ListTeams(ctx context.Context) ([]Team, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, created_at FROM teams ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Team
	for rows.Next() {
		t, err := scanTeam(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetTeam(ctx context.Context, id int64) (Team, error) {
	t, err := scanTeam(s.db.QueryRowContext(ctx, `SELECT id, name, created_at FROM teams WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

func (s *Store) TeamMemberIDs(ctx context.Context, teamID int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id FROM team_members WHERE team_id = ? ORDER BY user_id`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) TeamGrants(ctx context.Context, teamID int64) ([]UserGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT scope, value FROM team_grants WHERE team_id = ? ORDER BY scope, value`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserGrant
	for rows.Next() {
		var g UserGrant
		if err := rows.Scan(&g.Scope, &g.Value); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func normalizeGrantValues(values []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func (s *Store) CreateTeam(ctx context.Context, name string, now time.Time) (Team, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 {
		return Team{}, errors.New("team name must be 1 to 80 characters")
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO teams(name, created_at) VALUES(?, ?)`, name, nowText(now))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return Team{}, ErrTeamTaken
		}
		return Team{}, err
	}
	id, _ := res.LastInsertId()
	return Team{ID: id, Name: name, CreatedAt: now.UTC()}, nil
}

func (s *Store) UpdateTeam(ctx context.Context, id int64, name string, memberIDs []int64, groups, machines []string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 {
		return errors.New("team name must be 1 to 80 characters")
	}
	if _, err := s.GetTeam(ctx, id); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE teams SET name = ? WHERE id = ?`, name, id); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrTeamTaken
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM team_members WHERE team_id = ?`, id); err != nil {
		return err
	}
	for _, userID := range memberIDs {
		if userID <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO team_members(team_id, user_id) SELECT ?, id FROM users WHERE id = ?`, id, userID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM team_grants WHERE team_id = ?`, id); err != nil {
		return err
	}
	for _, g := range normalizeGrantValues(groups) {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO team_grants(team_id, scope, value) VALUES(?, 'group', ?)`, id, g); err != nil {
			return err
		}
	}
	for _, m := range normalizeGrantValues(machines) {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO team_grants(team_id, scope, value) VALUES(?, 'machine', ?)`, id, m); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteTeam(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM teams WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListEffectiveUserGrants returns direct user grants plus grants inherited from teams.
func (s *Store) ListEffectiveUserGrants(ctx context.Context, userID int64) ([]UserGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT scope, value FROM user_grants WHERE user_id = ?
		UNION
		SELECT tg.scope, tg.value FROM team_grants tg JOIN team_members tm ON tm.team_id = tg.team_id WHERE tm.user_id = ?
		ORDER BY scope, value`, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserGrant
	for rows.Next() {
		var g UserGrant
		if err := rows.Scan(&g.Scope, &g.Value); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) UserTeamNames(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.name FROM teams t JOIN team_members tm ON tm.team_id = t.id WHERE tm.user_id = ? ORDER BY t.name COLLATE NOCASE`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

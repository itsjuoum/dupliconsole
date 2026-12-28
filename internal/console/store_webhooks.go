package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Webhook struct {
	ID             int64
	Name           string
	Preset         string
	URL            string
	Headers        map[string]string
	BodyTemplate   string
	Enabled        bool
	Events         string
	FilterMachines string
	FilterBackups  string
	FilterTags     string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

const webhookCols = `id, name, preset, url, headers, body_template, enabled, events, filter_machines, filter_backups, filter_tags, created_at, updated_at`

func (s *Store) decryptWebhookHeaders(ctx context.Context, stored string) (map[string]string, error) {
	out := map[string]string{}
	if strings.TrimSpace(stored) == "" {
		return out, nil
	}
	plain, err := decryptWithStore(ctx, s, stored)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(plain) == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, err
	}
	return out, nil
}

type rawWebhook struct {
	w                        Webhook
	storedURL, storedHeaders string
}

func scanRawWebhook(sc interface{ Scan(...any) error }) (rawWebhook, error) {
	var raw rawWebhook
	var enabled int
	var created, updated string
	err := sc.Scan(&raw.w.ID, &raw.w.Name, &raw.w.Preset, &raw.storedURL, &raw.storedHeaders, &raw.w.BodyTemplate, &enabled, &raw.w.Events, &raw.w.FilterMachines, &raw.w.FilterBackups, &raw.w.FilterTags, &created, &updated)
	if err != nil {
		return raw, err
	}
	raw.w.Enabled = enabled != 0
	raw.w.CreatedAt, raw.w.UpdatedAt = parseTime(created), parseTime(updated)
	return raw, nil
}

func (s *Store) decryptWebhook(ctx context.Context, raw rawWebhook) (Webhook, error) {
	w := raw.w
	var err error
	if w.URL, err = decryptWithStore(ctx, s, raw.storedURL); err != nil {
		return w, err
	}
	w.Headers, err = s.decryptWebhookHeaders(ctx, raw.storedHeaders)
	return w, err
}

func (s *Store) scanWebhookRow(ctx context.Context, sc interface{ Scan(...any) error }) (Webhook, error) {
	raw, err := scanRawWebhook(sc)
	if err != nil {
		return Webhook{}, err
	}
	return s.decryptWebhook(ctx, raw)
}

func (s *Store) ListWebhooks(ctx context.Context) ([]Webhook, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+webhookCols+` FROM webhooks ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	var raws []rawWebhook
	for rows.Next() {
		raw, err := scanRawWebhook(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		raws = append(raws, raw)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	out := make([]Webhook, 0, len(raws))
	for _, raw := range raws {
		w, err := s.decryptWebhook(ctx, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, nil
}

func (s *Store) GetWebhook(ctx context.Context, id int64) (Webhook, error) {
	w, err := s.scanWebhookRow(ctx, s.db.QueryRowContext(ctx, `SELECT `+webhookCols+` FROM webhooks WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

func (s *Store) encryptWebhookHeaders(ctx context.Context, headers map[string]string) (string, error) {
	if len(headers) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(headers)
	if err != nil {
		return "", err
	}
	return encryptWithStore(ctx, s, string(raw))
}

func (s *Store) CreateWebhook(ctx context.Context, w Webhook, now time.Time) (Webhook, error) {
	if w.Preset == "" {
		w.Preset = "generic"
	}
	headers, err := s.encryptWebhookHeaders(ctx, w.Headers)
	if err != nil {
		return Webhook{}, err
	}
	storedURL, err := encryptWithStore(ctx, s, w.URL)
	if err != nil {
		return Webhook{}, err
	}
	enabled := 0
	if w.Enabled {
		enabled = 1
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO webhooks(name, preset, url, headers, body_template, enabled, events, filter_machines, filter_backups, filter_tags, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, w.Name, w.Preset, storedURL, headers, w.BodyTemplate, enabled, w.Events, w.FilterMachines, w.FilterBackups, w.FilterTags, nowText(now), nowText(now))
	if err != nil {
		return Webhook{}, err
	}
	w.ID, _ = res.LastInsertId()
	w.CreatedAt, w.UpdatedAt = now.UTC(), now.UTC()
	return w, nil
}

func (s *Store) UpdateWebhook(ctx context.Context, w Webhook, now time.Time) error {
	if w.Preset == "" {
		w.Preset = "generic"
	}
	headers, err := s.encryptWebhookHeaders(ctx, w.Headers)
	if err != nil {
		return err
	}
	storedURL, err := encryptWithStore(ctx, s, w.URL)
	if err != nil {
		return err
	}
	enabled := 0
	if w.Enabled {
		enabled = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE webhooks SET name = ?, preset = ?, url = ?, headers = ?, body_template = ?, enabled = ?, events = ?, filter_machines = ?, filter_backups = ?, filter_tags = ?, updated_at = ? WHERE id = ?`,
		w.Name, w.Preset, storedURL, headers, w.BodyTemplate, enabled, w.Events, w.FilterMachines, w.FilterBackups, w.FilterTags, nowText(now), w.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteWebhook(ctx context.Context, id int64) error {
	if _, err := s.GetWebhook(ctx, id); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM alert_deliveries WHERE channel = ?`, webhookChannelName(id)); err != nil {
		return err
	}
	_ = s.DeleteSetting(ctx, "notify."+webhookChannelName(id)+".paused")
	res, err := s.db.ExecContext(ctx, `DELETE FROM webhooks WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func webhookChannelName(id int64) string { return "webhook:" + strconv.FormatInt(id, 10) }

func parseWebhookChannel(channel string) (int64, bool) {
	raw, ok := strings.CutPrefix(channel, "webhook:")
	if !ok {
		return 0, false
	}
	id, ok := parseInt64(raw)
	return id, ok && id > 0
}

func sortedHeaderNames(headers map[string]string) []string {
	out := make([]string, 0, len(headers))
	for name := range headers {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

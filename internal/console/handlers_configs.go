package console

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	smartRetentionPolicy = "1W:1D,4W:1W,12M:1M"
	maxConfigImportBytes = 1 << 20
)

var variableNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

type configForm struct {
	Name            string
	Description     string
	TargetURL       string
	Sources         []string
	Filters         []BackupConfigFilter
	RetentionMode   string
	RetentionDays   string
	RetentionCount  string
	RetentionPolicy string
	Advanced        []backupConfigSetting
	ScheduleTime    string
	ScheduleRepeat  string
	ScheduleRule    string
	Encryption      string
	Passphrase      string
}

func generatePassphrase() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func splitConfigLines(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func parseConfigFilters(s string) []BackupConfigFilter {
	var out []BackupConfigFilter
	for i, line := range splitConfigLines(s) {
		include := true
		if strings.HasPrefix(line, "-") {
			include = false
			line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
		} else if strings.HasPrefix(line, "+") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "+"))
		}
		if line == "" {
			continue
		}
		out = append(out, BackupConfigFilter{Order: int64(i), Include: include, Expression: line})
	}
	return out
}

func formatConfigFilters(filters []BackupConfigFilter) string {
	var lines []string
	for _, f := range filters {
		prefix := "+"
		if !f.Include {
			prefix = "-"
		}
		lines = append(lines, prefix+" "+f.Expression)
	}
	return strings.Join(lines, "\n")
}

func normalizeOptionName(name string) string {
	name = strings.TrimSpace(name)
	if !strings.HasPrefix(name, "--") {
		name = "--" + name
	}
	return name
}

func parseConfigSettings(s string) ([]backupConfigSetting, error) {
	var out []backupConfigSetting
	for _, line := range splitConfigLines(s) {
		idx := strings.Index(line, "=")
		if idx <= 0 {
			return nil, fmt.Errorf("option line %q must be name=value", line)
		}
		name := normalizeOptionName(line[:idx])
		value := strings.TrimSpace(line[idx+1:])
		if strings.EqualFold(strings.TrimLeft(name, "-"), "passphrase") || strings.EqualFold(strings.TrimLeft(name, "-"), "encryption-module") {
			return nil, errors.New("passphrase and encryption module are set in the encryption field")
		}
		if len(name) < 3 || len(name) > 130 {
			return nil, errors.New("invalid option name")
		}
		out = append(out, backupConfigSetting{Name: name, Value: value})
	}
	return out, nil
}

func formatConfigSettings(settings []backupConfigSetting) string {
	var lines []string
	for _, s := range settings {
		lines = append(lines, strings.TrimLeft(s.Name, "-")+"="+s.Value)
	}
	return strings.Join(lines, "\n")
}

func parseDestination(raw string) (*url.URL, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, false
	}
	return u, true
}

func maskedDestination(raw string) string {
	u, ok := parseDestination(raw)
	if !ok || u.Scheme == "" {
		return defaultString(strings.TrimSpace(raw), "Not configured")
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.Scheme + "://" + u.Host + u.Path
}

func configScheduleSummary(cfg BackupConfig) string {
	if strings.TrimSpace(cfg.ScheduleRepeat) == "" {
		return "Manual only"
	}
	label := strings.TrimSpace(cfg.ScheduleRepeat)
	if cfg.ScheduleTime != "" {
		return cfg.ScheduleTime + " · repeat " + label
	}
	return "repeat " + label
}

func buildRetentionSettings(form configForm) ([]backupConfigSetting, error) {
	switch form.RetentionMode {
	case "", "keep_all":
		return nil, nil
	case "older_than":
		days, err := strconv.Atoi(strings.TrimSpace(form.RetentionDays))
		if err != nil || days < 1 || days > 36500 {
			return nil, errors.New("retention days must be between 1 and 36500")
		}
		return []backupConfigSetting{{Name: "--keep-time", Value: fmt.Sprintf("%dD", days)}}, nil
	case "keep_n":
		n, err := strconv.Atoi(strings.TrimSpace(form.RetentionCount))
		if err != nil || n < 1 || n > 100000 {
			return nil, errors.New("number of backups to keep must be between 1 and 100000")
		}
		return []backupConfigSetting{{Name: "--keep-versions", Value: strconv.Itoa(n)}}, nil
	case "smart":
		return []backupConfigSetting{{Name: "--retention-policy", Value: smartRetentionPolicy}}, nil
	case "custom":
		policy := strings.TrimSpace(form.RetentionPolicy)
		if policy == "" || len(policy) > 500 {
			return nil, errors.New("a custom retention policy is required")
		}
		return []backupConfigSetting{{Name: "--retention-policy", Value: policy}}, nil
	default:
		return nil, errors.New("unknown retention mode")
	}
}

func combinedConfigSettings(form configForm) ([]backupConfigSetting, error) {
	retention, err := buildRetentionSettings(form)
	if err != nil {
		return nil, err
	}
	out := append([]backupConfigSetting{}, form.Advanced...)
	for _, r := range retention {
		replaced := false
		for i := range out {
			switch {
			case r.Name == "--keep-time" && out[i].Name == "--keep-time",
				r.Name == "--keep-versions" && out[i].Name == "--keep-versions",
				r.Name == "--retention-policy" && out[i].Name == "--retention-policy":
				out[i] = r
				replaced = true
			}
		}
		if !replaced {
			out = append(out, r)
		}
	}
	return out, nil
}

func parseConfigForm(r *http.Request) (configForm, error) {
	f := configForm{
		Name:            cleanField(r.PostForm.Get("name"), 120),
		Description:     cleanField(r.PostForm.Get("description"), 1000),
		TargetURL:       strings.TrimSpace(r.PostForm.Get("target_url")),
		Sources:         splitConfigLines(r.PostForm.Get("sources")),
		Filters:         parseConfigFilters(r.PostForm.Get("filters")),
		RetentionMode:   strings.TrimSpace(r.PostForm.Get("retention_mode")),
		RetentionDays:   strings.TrimSpace(r.PostForm.Get("retention_days")),
		RetentionCount:  strings.TrimSpace(r.PostForm.Get("retention_count")),
		RetentionPolicy: strings.TrimSpace(r.PostForm.Get("retention_policy")),
		Encryption:      r.PostForm.Get("encryption"),
		Passphrase:      r.PostForm.Get("passphrase"),
	}
	advanced, err := parseConfigSettings(r.PostForm.Get("advanced_settings"))
	if err != nil {
		return f, err
	}
	f.Advanced = advanced
	if len(f.TargetURL) > 8192 {
		return f, errors.New("target URL is too long")
	}
	if r.PostForm.Get("schedule_enabled") == "1" {
		f.ScheduleTime = strings.TrimSpace(r.PostForm.Get("schedule_time"))
		f.ScheduleRepeat = strings.TrimSpace(r.PostForm.Get("schedule_repeat"))
		f.ScheduleRule = strings.TrimSpace(r.PostForm.Get("schedule_rule"))
		if f.ScheduleRepeat == "" {
			f.ScheduleRepeat = "1D"
		}
		if len(f.ScheduleRepeat) > 64 || len(f.ScheduleRule) > 256 {
			return f, errors.New("schedule repeat or rule is too long")
		}
		if f.ScheduleTime == "" {
			f.ScheduleTime = "12:00"
		}
		if _, err := time.Parse("15:04", f.ScheduleTime); err != nil {
			return f, errors.New("schedule time must be HH:MM")
		}
	} else {
		f.ScheduleTime, f.ScheduleRepeat, f.ScheduleRule = "", "", ""
	}
	if f.Encryption != "manual" {
		f.Encryption = "auto"
	}
	if len(f.Passphrase) > 4096 {
		return f, errors.New("passphrase is too long")
	}
	if f.Name == "" {
		return f, errors.New("backup name is required")
	}
	if len(f.Name) > 120 {
		return f, errors.New("backup name is too long")
	}
	return f, nil
}

func validateConfigForSubmit(f configForm) error {
	if f.TargetURL == "" {
		return errors.New("target URL is required before submitting")
	}
	if len(f.Sources) == 0 {
		return errors.New("at least one source path is required before submitting")
	}
	return nil
}

func storeConfigFromForm(ctx context.Context, store *Store, f configForm, existing *BackupConfig) (BackupConfig, string, error) {
	settings, err := combinedConfigSettings(f)
	if err != nil {
		return BackupConfig{}, "", err
	}
	settingsRaw, err := json.Marshal(settings)
	if err != nil {
		return BackupConfig{}, "", err
	}
	targetEnc, err := encryptWithStore(ctx, store, f.TargetURL)
	if err != nil {
		return BackupConfig{}, "", err
	}
	settingsEnc, err := encryptWithStore(ctx, store, string(settingsRaw))
	if err != nil {
		return BackupConfig{}, "", err
	}
	auto := f.Encryption != "manual"
	passEnc := ""
	plainPass := ""
	switch {
	case existing != nil && existing.Status != ConfigDraft:
		auto = existing.AutoPassphrase
		passEnc = existing.Passphrase
	case f.Encryption == "manual":
		if f.Passphrase != "" {
			plainPass = f.Passphrase
			passEnc, err = encryptWithStore(ctx, store, plainPass)
			if err != nil {
				return BackupConfig{}, "", err
			}
		} else if existing != nil && !existing.AutoPassphrase && existing.Passphrase != "" {
			passEnc = existing.Passphrase
		} else {
			return BackupConfig{}, "", errors.New("manual encryption requires an encryption key")
		}
	case auto:
		if existing != nil && existing.AutoPassphrase {
			passEnc = existing.Passphrase
		}
	}
	cfg := BackupConfig{
		Name: f.Name, Description: f.Description,
		TargetURL: targetEnc, Sources: f.Sources, Filters: f.Filters,
		Settings: settingsEnc, Passphrase: passEnc, AutoPassphrase: auto,
		ScheduleTime: f.ScheduleTime, ScheduleRepeat: f.ScheduleRepeat, ScheduleRule: f.ScheduleRule,
		Status: ConfigDraft,
	}
	if existing != nil {
		cfg.ID = existing.ID
		cfg.CreatedAt = existing.CreatedAt
		cfg.Status = existing.Status
	}
	return cfg, plainPass, nil
}

type backupConfigSaveResult struct {
	Config       BackupConfig
	GeneratedKey string
	Submitted    bool
}

func (s *Server) saveConfigFromRequest(w http.ResponseWriter, r *http.Request, existing *BackupConfig, submit bool) (backupConfigSaveResult, bool) {
	ctx := r.Context()
	now := time.Now().UTC()
	form, err := parseConfigForm(r)
	if err != nil {
		s.renderConfigFormError(w, r, form, existing, err.Error())
		return backupConfigSaveResult{}, false
	}
	if submit || (existing != nil && existing.Status == ConfigSubmitted) {
		if err := validateConfigForSubmit(form); err != nil {
			s.renderConfigFormError(w, r, form, existing, err.Error())
			return backupConfigSaveResult{}, false
		}
	}
	cfg, _, err := storeConfigFromForm(ctx, s.store, form, existing)
	if err != nil {
		s.renderConfigFormError(w, r, form, existing, err.Error())
		return backupConfigSaveResult{}, false
	}
	result := backupConfigSaveResult{Submitted: submit}
	if existing == nil {
		created, err := s.store.CreateBackupConfig(ctx, cfg, now)
		if err != nil {
			s.pageLoadError(w, r, "create backup config", err)
			return result, false
		}
		cfg = created
	} else {
		if err := s.store.UpdateBackupConfig(ctx, cfg, now); err != nil {
			if errors.Is(err, ErrNotFound) {
				s.redirect(w, r, "/configs", map[string][]string{"err": {"not_found"}})
				return result, false
			}
			s.pageLoadError(w, r, "update backup config", err)
			return result, false
		}
	}
	result.Config = cfg
	if submit {
		if cfg.AutoPassphrase {
			pass, err := decryptWithStore(ctx, s.store, cfg.Passphrase)
			if err != nil {
				s.pageLoadError(w, r, "read generated key", err)
				return result, false
			}
			if pass == "" {
				pass, err = generatePassphrase()
				if err != nil {
					s.pageLoadError(w, r, "generate passphrase", err)
					return result, false
				}
				enc, err := encryptWithStore(ctx, s.store, pass)
				if err != nil {
					s.pageLoadError(w, r, "store passphrase", err)
					return result, false
				}
				cfg.Passphrase = enc
				if err := s.store.SetConfigPassphrase(ctx, cfg.ID, enc, now); err != nil {
					s.pageLoadError(w, r, "store passphrase", err)
					return result, false
				}
				result.GeneratedKey = pass
			}
		} else if cfg.Passphrase == "" {
			result.Config = cfg
			s.renderConfigFormError(w, r, form, existing, "manual encryption requires an encryption key")
			return result, false
		}
		if cfg.Status != ConfigSubmitted {
			if err := s.store.SetBackupConfigStatus(ctx, cfg.ID, ConfigSubmitted, now); err != nil {
				s.pageLoadError(w, r, "submit backup config", err)
				return result, false
			}
			cfg.Status = ConfigSubmitted
			result.Config = cfg
		}
	}
	if submit || cfg.Status == ConfigSubmitted {
		s.pushConfigToAssignedMachines(ctx, cfg.ID)
	}
	return result, true
}

func (s *Server) pushConfigToAssignedMachines(ctx context.Context, configID int64) {
	ids, err := s.store.ConfigMachineIDs(ctx, configID)
	if err != nil {
		return
	}
	for _, id := range ids {
		_ = s.hub.PushSettings(ctx, id)
	}
}

func (s *Server) renderConfigFormError(w http.ResponseWriter, r *http.Request, form configForm, existing *BackupConfig, msg string) {
	page := configPage{basePage: s.newBasePage(r, "Backup Configuration", "configs", false)}
	page.Error = msg
	if existing != nil {
		page.Config.ID = existing.ID
		page.Config.UpdatedAt = existing.UpdatedAt
	} else {
		page.IsNew = true
	}
	page.Config.Status = ConfigDraft
	if existing != nil {
		page.Config.Status = existing.Status
	}
	view := backupConfigView{
		ID: page.Config.ID, Name: form.Name, Description: form.Description,
		TargetURL: form.TargetURL, Destination: maskedDestination(form.TargetURL),
		SourcesText: strings.Join(form.Sources, "\n"), FiltersText: formatConfigFilters(form.Filters),
		RetentionMode: form.RetentionMode, RetentionDays: form.RetentionDays,
		RetentionCount: form.RetentionCount, RetentionPolicy: form.RetentionPolicy,
		AdvancedSettingsText: formatConfigSettings(form.Advanced),
		ScheduleTime:         form.ScheduleTime, ScheduleRepeat: form.ScheduleRepeat, ScheduleRule: form.ScheduleRule,
		ScheduleSummary: configScheduleSummary(BackupConfig{ScheduleTime: form.ScheduleTime, ScheduleRepeat: form.ScheduleRepeat}),
		Status:          page.Config.Status, AutoPassphrase: form.Encryption == "auto",
		HasManualKey: form.Encryption == "manual",
	}
	if view.RetentionMode == "" {
		view.RetentionMode = "keep_all"
	}
	page.Config = view
	page.IsNew = existing == nil
	s.renderStatus(w, r, http.StatusUnprocessableEntity, "config.html", page)
}

func decryptBackupConfigView(ctx context.Context, store *Store, cfg BackupConfig) (backupConfigView, error) {
	view := backupConfigView{
		ID: cfg.ID, Name: cfg.Name, Description: cfg.Description,
		SourcesText: strings.Join(cfg.Sources, "\n"), FiltersText: formatConfigFilters(cfg.Filters),
		ScheduleTime: cfg.ScheduleTime, ScheduleRepeat: cfg.ScheduleRepeat, ScheduleRule: cfg.ScheduleRule,
		ScheduleSummary: configScheduleSummary(cfg), Status: cfg.Status, StatusClass: "muted",
		AutoPassphrase: cfg.AutoPassphrase, HasManualKey: !cfg.AutoPassphrase && cfg.Passphrase != "",
		UpdatedAt: cfg.UpdatedAt, RetentionMode: "keep_all",
	}
	switch cfg.Status {
	case ConfigSubmitted:
		view.StatusClass = "success"
	case ConfigDraft:
		view.StatusClass = "warning"
	}
	target, err := decryptWithStore(ctx, store, cfg.TargetURL)
	if err != nil {
		return view, err
	}
	view.TargetURL = target
	view.Destination = maskedDestination(target)
	var settings []backupConfigSetting
	if cfg.Settings != "" {
		raw, err := decryptWithStore(ctx, store, cfg.Settings)
		if err != nil {
			return view, err
		}
		if err := json.Unmarshal([]byte(raw), &settings); err != nil {
			return view, err
		}
	}
	var advanced []backupConfigSetting
	for _, s := range settings {
		switch s.Name {
		case "--keep-time", "keep-time":
			days := strings.TrimRight(strings.TrimSuffix(s.Value, "D"), "d")
			view.RetentionMode, view.RetentionDays = "older_than", days
		case "--keep-versions", "keep-versions":
			view.RetentionMode, view.RetentionCount = "keep_n", s.Value
		case "--retention-policy", "retention-policy":
			if s.Value == smartRetentionPolicy {
				view.RetentionMode = "smart"
			} else {
				view.RetentionMode, view.RetentionPolicy = "custom", s.Value
			}
		default:
			advanced = append(advanced, s)
		}
	}
	view.AdvancedSettingsText = formatConfigSettings(advanced)
	return view, nil
}

func (s *Server) handleConfigs(w http.ResponseWriter, r *http.Request) {
	if s.confidentialGuard(w, r) {
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()
	configs, err := s.store.ListBackupConfigs(ctx, false)
	if err != nil {
		s.pageLoadError(w, r, "backup configs", err)
		return
	}
	showDrafts := r.URL.Query().Get("drafts") == "1"
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	page := configsPage{
		basePage:   s.newBasePage(r, "Backup Configurations", "configs", false),
		ShowDrafts: showDrafts, Search: search,
	}
	for _, cfg := range configs {
		if cfg.Status == ConfigDraft {
			page.DraftCount++
			if !showDrafts {
				continue
			}
		}
		view, err := decryptBackupConfigView(ctx, s.store, cfg)
		if err != nil {
			s.pageLoadError(w, r, "decrypt backup config", err)
			return
		}
		ids, _ := s.store.ConfigMachineIDs(ctx, cfg.ID)
		view.AssignedCount = len(ids)
		view.CanArchive = len(ids) == 0
		for _, id := range ids {
			if m, err := s.store.GetMachine(ctx, id); err == nil {
				_, missing, rerr := RenderBackupConfig(ctx, s.store, cfg, m)
				if rerr != nil || len(missing) > 0 {
					view.MissingCount++
				}
			}
		}
		if search != "" {
			hay := strings.ToLower(view.Name + " " + view.Description + " " + view.Destination + " " + view.TargetURL)
			if !strings.Contains(hay, strings.ToLower(search)) {
				continue
			}
		}
		page.Configs = append(page.Configs, view)
	}
	if id := r.URL.Query().Get("reveal"); id != "" {
		if rev, ok := s.takeReveal(id, now); ok {
			page.NewKey = rev.URL
			page.NewKeyLabel = rev.Label
		} else {
			page.Error = "The one-time encryption key display expired or was already viewed."
		}
	}
	s.render(w, r, "configs.html", page)
}

func (s *Server) handleConfigImport(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.confidentialGuard(w, r) {
		return
	}
	file, header, err := r.FormFile("config_file")
	if err != nil {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"config_import_invalid"}})
		return
	}
	defer file.Close()
	if header.Size <= 0 || header.Size > maxConfigImportBytes {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"config_import_too_large"}})
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigImportBytes+1))
	if err != nil || len(data) == 0 {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"config_import_invalid"}})
		return
	}
	if int64(len(data)) > maxConfigImportBytes {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"config_import_too_large"}})
		return
	}
	form, err := parseDuplicatiConfigExport(data)
	if err != nil {
		code := "config_import_invalid"
		if errors.Is(err, errEncryptedConfigFile) {
			code = "config_import_encrypted"
		}
		s.redirect(w, r, "/configs", map[string][]string{"err": {code}})
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()
	cfg, _, err := storeConfigFromForm(ctx, s.store, form, nil)
	if err != nil {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"config_import_invalid"}})
		return
	}
	created, err := s.store.CreateBackupConfig(ctx, cfg, now)
	if err != nil {
		s.pageLoadError(w, r, "import backup config", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "config", "", fmt.Sprintf("Backup configuration imported: %s", created.Name), now)
	s.redirect(w, r, "/configs/"+strconv.FormatInt(created.ID, 10), map[string][]string{"ok": {"config_imported"}})
}

func (s *Server) handleConfigNew(w http.ResponseWriter, r *http.Request) {
	if s.confidentialGuard(w, r) {
		return
	}
	page := configPage{
		basePage: s.newBasePage(r, "New Backup Configuration", "configs", false), IsNew: true,
		Config: backupConfigView{
			AutoPassphrase: true, ScheduleTime: "12:00", ScheduleRepeat: "1D",
			Status: ConfigDraft, StatusClass: "warning", RetentionMode: "smart",
			ScheduleSummary: "12:00 · repeat 1D",
		},
	}
	s.render(w, r, "config.html", page)
}

func (s *Server) handleConfigCreate(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.confidentialGuard(w, r) {
		return
	}
	submit := r.PostForm.Get("action") == "submit"
	result, ok := s.saveConfigFromRequest(w, r, nil, submit)
	if !ok {
		return
	}
	if result.GeneratedKey != "" {
		reveal := s.putReveal(result.GeneratedKey, result.Config.Name, time.Now().UTC())
		s.redirect(w, r, "/configs", map[string][]string{"reveal": {reveal}, "ok": {"config_submitted"}})
		return
	}
	if submit {
		s.redirect(w, r, "/configs", map[string][]string{"ok": {"config_submitted"}})
		return
	}
	s.redirect(w, r, "/configs/"+strconv.FormatInt(result.Config.ID, 10), map[string][]string{"ok": {"config_draft"}})
}

func (s *Server) handleConfigEdit(w http.ResponseWriter, r *http.Request) {
	if s.confidentialGuard(w, r) {
		return
	}
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.renderMessage(w, r, http.StatusNotFound, "Configuration not found", "Configuration not found", "That backup configuration does not exist.")
		return
	}
	cfg, err := s.store.GetBackupConfig(ctx, id)
	if errors.Is(err, ErrNotFound) || cfg.Status == ConfigArchived {
		s.renderMessage(w, r, http.StatusNotFound, "Configuration not found", "Configuration not found", "That backup configuration does not exist.")
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "backup config", err)
		return
	}
	view, err := decryptBackupConfigView(ctx, s.store, cfg)
	if err != nil {
		s.pageLoadError(w, r, "decrypt backup config", err)
		return
	}
	page := configPage{basePage: s.newBasePage(r, view.Name, "configs", false), Config: view}
	s.render(w, r, "config.html", page)
}

func (s *Server) handleConfigUpdate(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.confidentialGuard(w, r) {
		return
	}
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"not_found"}})
		return
	}
	existing, err := s.store.GetBackupConfig(ctx, id)
	if errors.Is(err, ErrNotFound) || existing.Status == ConfigArchived {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "backup config", err)
		return
	}
	submit := r.PostForm.Get("action") == "submit"
	result, ok := s.saveConfigFromRequest(w, r, &existing, submit)
	if !ok {
		return
	}
	if result.GeneratedKey != "" {
		reveal := s.putReveal(result.GeneratedKey, result.Config.Name, time.Now().UTC())
		s.redirect(w, r, "/configs", map[string][]string{"reveal": {reveal}, "ok": {"config_submitted"}})
		return
	}
	s.redirect(w, r, "/configs/"+strconv.FormatInt(result.Config.ID, 10), map[string][]string{"ok": {"config_saved"}})
}

func (s *Server) handleConfigArchive(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.confidentialGuard(w, r) {
		return
	}
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"not_found"}})
		return
	}
	now := time.Now().UTC()
	cfg, err := s.store.GetBackupConfig(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "backup config", err)
		return
	}
	if err := s.store.ArchiveBackupConfig(ctx, id, now); err != nil {
		s.redirect(w, r, "/configs", map[string][]string{"err": {"config_in_use"}})
		return
	}
	_ = s.store.AddEvent(ctx, "info", "config", "", fmt.Sprintf("Backup configuration archived: %s", cfg.Name), now)
	s.redirect(w, r, "/configs", map[string][]string{"ok": {"config_archived"}})
}

// --- machine variables and assignments ---

func (s *Server) machineConfigPageData(ctx context.Context, m Machine) ([]machineVariableView, []assignableConfigView, []string) {
	var variables []machineVariableView
	if stored, err := s.store.ListMachineVariables(ctx, m.ID); err == nil {
		for _, v := range stored {
			vw := machineVariableView{Name: v.Name, Secret: v.Secret, UpdatedAt: v.UpdatedAt, ValueLabel: "Secret"}
			if !v.Secret {
				if plain, err := decryptWithStore(ctx, s.store, v.Value); err == nil {
					vw.ValueLabel = plain
				} else {
					vw.ValueLabel = "Unavailable"
				}
			}
			variables = append(variables, vw)
		}
	}
	assigned := map[int64]bool{}
	for _, id := range mustMachineConfigIDs(ctx, s.store, m.ID) {
		assigned[id] = true
	}
	configs, _ := s.store.ListBackupConfigs(ctx, false)
	var views []assignableConfigView
	var warnings []string
	for _, cfg := range configs {
		if cfg.Status != ConfigSubmitted {
			continue
		}
		v := assignableConfigView{BackupConfig: cfg, Selected: assigned[cfg.ID]}
		_, missing, err := RenderBackupConfig(ctx, s.store, cfg, m)
		if err != nil {
			v.Missing = err.Error()
		} else if len(missing) > 0 {
			v.Missing = "Missing: " + strings.Join(missing, ", ")
		}
		if v.Selected && v.Missing != "" {
			warnings = append(warnings, cfg.Name+": "+v.Missing)
		}
		views = append(views, v)
	}
	return variables, views, warnings
}

func mustMachineConfigIDs(ctx context.Context, store *Store, machineID string) []int64 {
	ids, err := store.MachineConfigIDs(ctx, machineID)
	if err != nil {
		return nil
	}
	return ids
}

func (s *Server) handleMachineVariableSave(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.confidentialGuard(w, r) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	m, err := s.store.GetMachine(ctx, id)
	back := "/machines/" + id + "#variables"
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "machine variables", err)
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if !variableNamePattern.MatchString(name) {
		s.redirect(w, r, back, map[string][]string{"err": {"variable_name"}})
		return
	}
	value := r.PostForm.Get("value")
	if len(value) > 4096 {
		s.redirect(w, r, back, map[string][]string{"err": {"variable_value"}})
		return
	}
	secret := r.PostForm.Get("secret") == "1"
	existing, existingErr := s.store.GetMachineVariable(ctx, id, name)
	if existingErr != nil && !errors.Is(existingErr, ErrNotFound) {
		s.pageLoadError(w, r, "machine variable", existingErr)
		return
	}
	var enc string
	switch {
	case existingErr == nil && value == "":
		if existing.Secret && !secret {
			s.redirect(w, r, back, map[string][]string{"err": {"variable_secret_plain"}})
			return
		}
		enc = existing.Value
	case value == "":
		s.redirect(w, r, back, map[string][]string{"err": {"variable_value"}})
		return
	default:
		enc, err = encryptWithStore(ctx, s.store, value)
		if err != nil {
			s.pageLoadError(w, r, "encrypt variable", err)
			return
		}
	}
	if err := s.store.SetMachineVariable(ctx, MachineVariable{MachineID: id, Name: name, Value: enc, Secret: secret}, time.Now().UTC()); err != nil {
		http.Error(w, "could not save variable", http.StatusInternalServerError)
		return
	}
	_ = s.hub.PushSettings(ctx, id)
	_ = s.store.AddEvent(ctx, "info", "config", id, fmt.Sprintf("Machine variable updated: %s", name), time.Now().UTC())
	_ = m
	s.redirect(w, r, back, map[string][]string{"ok": {"variable_saved"}})
}

func (s *Server) handleMachineVariableDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.confidentialGuard(w, r) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	back := "/machines/" + id + "#variables"
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if !variableNamePattern.MatchString(name) {
		s.redirect(w, r, back, map[string][]string{"err": {"variable_name"}})
		return
	}
	if err := s.store.DeleteMachineVariable(ctx, id, name); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, back, map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		http.Error(w, "could not delete variable", http.StatusInternalServerError)
		return
	}
	_ = s.hub.PushSettings(ctx, id)
	_ = s.store.AddEvent(ctx, "info", "config", id, fmt.Sprintf("Machine variable deleted: %s", name), time.Now().UTC())
	s.redirect(w, r, back, map[string][]string{"ok": {"variable_deleted"}})
}

func parseConfigIDs(r *http.Request) ([]int64, error) {
	var out []int64
	seen := map[int64]bool{}
	for _, raw := range r.PostForm["config_ids"] {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return nil, errors.New("invalid configuration selection")
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func validateAssignableConfigs(ctx context.Context, store *Store, ids []int64) error {
	for _, id := range ids {
		cfg, err := store.GetBackupConfig(ctx, id)
		if err != nil || cfg.Status != ConfigSubmitted {
			return errors.New("only submitted configurations can be assigned")
		}
	}
	return nil
}

func (s *Server) handleMachineConfigs(w http.ResponseWriter, r *http.Request, _ Session) {
	if s.confidentialGuard(w, r) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	back := "/machines/" + id + "#configs"
	m, err := s.store.GetMachine(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "assign configs", err)
		return
	}
	ids, err := parseConfigIDs(r)
	if err != nil {
		s.redirect(w, r, back, map[string][]string{"err": {"config_invalid"}})
		return
	}
	if err := validateAssignableConfigs(ctx, s.store, ids); err != nil {
		s.redirect(w, r, back, map[string][]string{"err": {"config_invalid"}})
		return
	}
	now := time.Now().UTC()
	if err := s.store.ReplaceMachineConfigAssignments(ctx, m.ID, ids, now); err != nil {
		http.Error(w, "could not save backup assignments", http.StatusInternalServerError)
		return
	}
	_ = s.hub.PushSettings(ctx, m.ID)
	_ = s.store.AddEvent(ctx, "info", "config", m.ID, fmt.Sprintf("Assigned backups updated (%d configurations)", len(ids)), now)
	s.redirect(w, r, back, map[string][]string{"ok": {"configs_saved"}})
}

package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var placeholderPattern = regexp.MustCompile(`\$\{([^}]+)\}`)

type backupConfigSetting struct {
	Name  string `json:"Name"`
	Value string `json:"Value"`
}

// RenderBackupConfig turns a stored configuration into the Duplicati
// ImportExportStructure payload for one machine. It reports missing or
// disallowed variables instead of sending an unresolved placeholder.
func RenderBackupConfig(ctx context.Context, store *Store, cfg BackupConfig, machine Machine) (payload string, missing []string, err error) {
	targetURL, err := decryptWithStore(ctx, store, cfg.TargetURL)
	if err != nil {
		return "", nil, fmt.Errorf("decrypt target URL: %w", err)
	}
	passphrase, err := decryptWithStore(ctx, store, cfg.Passphrase)
	if err != nil {
		return "", nil, fmt.Errorf("decrypt passphrase: %w", err)
	}
	settingsJSON := "[]"
	if cfg.Settings != "" {
		settingsJSON, err = decryptWithStore(ctx, store, cfg.Settings)
		if err != nil {
			return "", nil, fmt.Errorf("decrypt settings: %w", err)
		}
	}
	var settings []backupConfigSetting
	if err := json.Unmarshal([]byte(settingsJSON), &settings); err != nil {
		return "", nil, fmt.Errorf("decode settings: %w", err)
	}
	storedVars, err := store.ListMachineVariables(ctx, machine.ID)
	if err != nil {
		return "", nil, err
	}
	varByID := make(map[string]MachineVariable, len(storedVars))
	for _, v := range storedVars {
		varByID[v.Name] = v
	}
	decryptedVars := map[string]string{}
	missingSet := map[string]bool{}
	addMissing := func(reason string) {
		if !missingSet[reason] {
			missingSet[reason] = true
			missing = append(missing, reason)
		}
	}
	resolve := func(input string, allowSecret, urlEncode bool) (string, error) {
		if !strings.Contains(input, "${") {
			return input, nil
		}
		var b strings.Builder
		last := 0
		for _, m := range placeholderPattern.FindAllStringSubmatchIndex(input, -1) {
			b.WriteString(input[last:m[0]])
			key := input[m[2]:m[3]]
			var value string
			found := true
			switch {
			case key == "machineid":
				value = defaultString(machine.ReportedMachineID, machine.ID)
			case key == "machinename":
				value = machine.DisplayName()
			case key == "orgid":
				value = machineOrganizationID(machine)
			case strings.HasPrefix(key, "var:"):
				name := strings.TrimPrefix(key, "var:")
				v, ok := varByID[name]
				if !ok {
					found = false
					addMissing("var:" + name + " (missing)")
				} else if v.Secret && !allowSecret {
					found = false
					addMissing("var:" + name + " (secret not allowed here)")
				} else {
					if cached, ok := decryptedVars[name]; ok {
						value = cached
					} else {
						plain, derr := decryptWithStore(ctx, store, v.Value)
						if derr != nil {
							return "", derr
						}
						decryptedVars[name] = plain
						value = plain
					}
				}
			default:
				// Unknown placeholders are left untouched rather than treated as
				// a variable; Duplicati can decide whether they are meaningful.
				b.WriteString(input[m[0]:m[1]])
				last = m[1]
				continue
			}
			if !found {
				b.WriteString("")
			} else if urlEncode {
				b.WriteString(strings.ReplaceAll(url.QueryEscape(value), "+", "%20"))
			} else {
				b.WriteString(value)
			}
			last = m[1]
		}
		b.WriteString(input[last:])
		return b.String(), nil
	}

	name, err := resolve(cfg.Name, false, false)
	if err != nil {
		return "", missing, err
	}
	description, err := resolve(cfg.Description, false, false)
	if err != nil {
		return "", missing, err
	}
	resolvedURL, err := resolve(targetURL, true, true)
	if err != nil {
		return "", missing, err
	}
	sources := make([]string, 0, len(cfg.Sources))
	for _, src := range cfg.Sources {
		v, err := resolve(src, false, false)
		if err != nil {
			return "", missing, err
		}
		sources = append(sources, v)
	}
	filters := make([]map[string]any, 0, len(cfg.Filters))
	for _, f := range cfg.Filters {
		expr, err := resolve(f.Expression, false, false)
		if err != nil {
			return "", missing, err
		}
		filters = append(filters, map[string]any{"Order": f.Order, "Include": f.Include, "Expression": expr})
	}
	outSettings := []backupConfigSetting{}
	if passphrase != "" {
		outSettings = append(outSettings, backupConfigSetting{Name: "encryption-module", Value: "aes"})
		outSettings = append(outSettings, backupConfigSetting{Name: "passphrase", Value: passphrase})
	}
	for _, s := range settings {
		v, err := resolve(s.Value, true, false)
		if err != nil {
			return "", missing, err
		}
		if strings.EqualFold(strings.TrimLeft(s.Name, "-"), "passphrase") || strings.EqualFold(strings.TrimLeft(s.Name, "-"), "encryption-module") {
			return "", missing, errors.New("passphrase and encryption module are controlled by the encryption field")
		}
		outSettings = append(outSettings, backupConfigSetting{Name: s.Name, Value: v})
	}
	if len(missing) > 0 {
		return "", missing, nil
	}

	var schedule any
	if strings.TrimSpace(cfg.ScheduleRepeat) != "" {
		at := time.Now().UTC()
		if cfg.ScheduleTime != "" {
			if parsed, err := time.Parse("15:04", cfg.ScheduleTime); err == nil {
				at = time.Date(at.Year(), at.Month(), at.Day(), parsed.Hour(), parsed.Minute(), 0, 0, time.UTC)
			}
		}
		schedule = map[string]any{
			"ID":      0,
			"Tags":    []string{},
			"Time":    at.Format("2006-01-02T15:04:05"),
			"Repeat":  strings.TrimSpace(cfg.ScheduleRepeat),
			"LastRun": "0001-01-01T00:00:00",
			"Rule":    strings.TrimSpace(cfg.ScheduleRule),
		}
	}
	backup := map[string]any{
		"ID":                   nil,
		"ExternalID":           nil,
		"Name":                 name,
		"Description":          description,
		"Tags":                 []string{},
		"TargetURL":            resolvedURL,
		"DBPath":               nil,
		"ConnectionStringID":   -1,
		"OperationType":        "Backup",
		"Sources":              sources,
		"Settings":             outSettings,
		"Filters":              filters,
		"Metadata":             map[string]string{},
		"AdditionalTargetURLs": []any{},
	}
	structure := map[string]any{
		"CreatedByVersion": "2.4.1.2",
		"Schedule":         schedule,
		"Backup":           backup,
		"DisplayNames":     map[string]string{},
	}
	raw, err := json.Marshal(structure)
	if err != nil {
		return "", missing, err
	}
	return string(raw), nil, nil
}

// BuildBackupConfigParams returns the backupconfig:* parameters for one
// machine. A configuration held back by missing variables keeps its last
// successfully pushed payload so Duplicati's full-replacement updatesettings
// does not delete an already-running backup.
func BuildBackupConfigParams(ctx context.Context, store *Store, machine Machine, now time.Time) (map[string]string, error) {
	configs, err := store.ConfigsForMachine(ctx, machine.ID)
	if err != nil {
		return nil, err
	}
	params := map[string]string{}
	for _, cfg := range configs {
		payload, missing, err := RenderBackupConfig(ctx, store, cfg, machine)
		key := fmt.Sprintf("backupconfig:%d", cfg.ID)
		if err == nil && len(missing) == 0 {
			params[key] = payload
			enc, eerr := encryptWithStore(ctx, store, payload)
			if eerr == nil {
				_ = store.SaveConfigPush(ctx, machine.ID, cfg.ID, enc, now)
			}
			continue
		}
		// Hold back the change, but preserve the previous payload if this
		// machine already had the backup.
		if prev, perr := store.GetConfigPush(ctx, machine.ID, cfg.ID); perr == nil {
			if oldPayload, derr := decryptWithStore(ctx, store, prev); derr == nil && oldPayload != "" {
				params[key] = oldPayload
			}
		}
	}
	return params, nil
}

package console

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

var errEncryptedConfigFile = errors.New("encrypted configuration file")

type duplicatiConfigExport struct {
	Backup *struct {
		Name        string   `json:"Name"`
		Description string   `json:"Description"`
		TargetURL   string   `json:"TargetURL"`
		Sources     []string `json:"Sources"`
		Settings    []struct {
			Filter string          `json:"Filter"`
			Name   string          `json:"Name"`
			Value  json.RawMessage `json:"Value"`
		} `json:"Settings"`
		Filters []struct {
			Order      int64  `json:"Order"`
			Include    bool   `json:"Include"`
			Expression string `json:"Expression"`
		} `json:"Filters"`
	} `json:"Backup"`
	Schedule *struct {
		Time        string   `json:"Time"`
		Repeat      string   `json:"Repeat"`
		Rule        string   `json:"Rule"`
		AllowedDays []string `json:"AllowedDays"`
	} `json:"Schedule"`
}

func duplicatiScalar(raw json.RawMessage) string {
	value := strings.TrimSpace(string(raw))
	if value == "" || value == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return value
}

func duplicatiScheduleRule(rule string, allowed []string) string {
	if strings.TrimSpace(rule) != "" {
		for _, part := range strings.Split(rule, ";") {
			if key, value, ok := strings.Cut(part, "="); ok && strings.EqualFold(strings.TrimSpace(key), "AllowedWeekDays") {
				if days, err := normalizeScheduleDays(value); err == nil {
					return days
				}
				return strings.TrimSpace(rule)
			}
		}
		if days, err := normalizeScheduleDays(rule); err == nil {
			return days
		}
		return strings.TrimSpace(rule)
	}
	if len(allowed) > 0 {
		if days, err := normalizeScheduleDays(strings.Join(allowed, ",")); err == nil {
			return days
		}
	}
	return ""
}

func parseDuplicatiConfigExport(data []byte) (configForm, error) {
	if len(data) >= 3 && string(data[:3]) == "AES" {
		return configForm{}, errEncryptedConfigFile
	}
	var export duplicatiConfigExport
	if err := json.Unmarshal(data, &export); err != nil || export.Backup == nil {
		return configForm{}, errors.New("invalid Duplicati configuration export")
	}
	f := configForm{
		Name:          cleanField(export.Backup.Name, 120),
		Description:   cleanField(export.Backup.Description, 1000),
		TargetURL:     strings.TrimSpace(export.Backup.TargetURL),
		Encryption:    "auto",
		RetentionMode: "keep_all",
	}
	if f.Name == "" {
		return configForm{}, errors.New("backup name is required")
	}
	if len(f.TargetURL) > 8192 {
		return configForm{}, errors.New("target URL is too long")
	}
	for _, source := range export.Backup.Sources {
		if source = strings.TrimSpace(source); source != "" {
			f.Sources = append(f.Sources, source)
		}
	}

	sort.SliceStable(export.Backup.Filters, func(i, j int) bool {
		return export.Backup.Filters[i].Order < export.Backup.Filters[j].Order
	})
	for i, filter := range export.Backup.Filters {
		expression := strings.TrimSpace(filter.Expression)
		if expression == "" {
			continue
		}
		order := filter.Order
		if order == 0 {
			order = int64(i)
		}
		f.Filters = append(f.Filters, BackupConfigFilter{Order: order, Include: filter.Include, Expression: expression})
	}

	for _, setting := range export.Backup.Settings {
		name := strings.TrimSpace(setting.Name)
		if name == "" {
			continue
		}
		if strings.TrimSpace(setting.Filter) != "" {
			return configForm{}, errors.New("filter-scoped settings are not supported")
		}
		value := duplicatiScalar(setting.Value)
		switch strings.ToLower(strings.TrimLeft(name, "-")) {
		case "passphrase":
			if value != "" {
				f.Encryption = "manual"
				f.Passphrase = value
			}
		case "encryption-module":
			// Encryption is represented by the manual key field in DupliConsole.
		default:
			norm := normalizeOptionName(name)
			if len(norm) < 3 || len(norm) > 130 {
				return configForm{}, errors.New("invalid option name")
			}
			f.Advanced = append(f.Advanced, backupConfigSetting{Name: norm, Value: value})
		}
	}
	if len(f.Passphrase) > 4096 {
		return configForm{}, errors.New("passphrase is too long")
	}

	if export.Schedule != nil {
		repeat := strings.TrimSpace(export.Schedule.Repeat)
		if repeat != "" {
			if len(repeat) > 64 {
				return configForm{}, errors.New("schedule repeat is too long")
			}
			rule := duplicatiScheduleRule(export.Schedule.Rule, export.Schedule.AllowedDays)
			if len(rule) > 256 {
				return configForm{}, errors.New("schedule rule is too long")
			}
			timeOfDay := parseDuplicatiScheduleTime(export.Schedule.Time)
			if timeOfDay == "" {
				timeOfDay = "12:00"
			}
			f.ScheduleTime = timeOfDay
			f.ScheduleRepeat = repeat
			f.ScheduleRule = rule
		}
	}
	return f, nil
}

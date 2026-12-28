package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var versionChannels = map[string]bool{
	"stable": true, "beta": true, "canary": true, "experimental": true, "debug": true,
}

const defaultVersionManifestBase = "https://updates.duplicati.com"

type versionManifest struct {
	Displayname string `json:"Displayname"`
	Version     string `json:"Version"`
	ReleaseTime string `json:"ReleaseTime"`
	ReleaseType string `json:"ReleaseType"`
}

// parseVersionManifest extracts the JSON object from Duplicati's signed
// manifest (which prefixes one or more //SIGJSON lines).
func parseVersionManifest(raw []byte) (versionManifest, error) {
	var out versionManifest
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if !strings.HasPrefix(line, "{") {
			continue
		}
		if err := json.Unmarshal([]byte(line), &out); err != nil {
			continue
		}
		if strings.TrimSpace(out.Version) != "" {
			return out, nil
		}
	}
	return out, errors.New("update manifest did not contain a version object")
}

func (s *Server) versionManifestBase(ctx context.Context) string {
	if base := strings.TrimSpace(s.stringSetting(ctx, "version.manifest_base")); base != "" {
		return strings.TrimRight(base, "/")
	}
	return defaultVersionManifestBase
}

func (s *Server) refreshVersionChannel(ctx context.Context, channel string) error {
	if !versionChannels[channel] {
		return errors.New("unknown update channel")
	}
	now := time.Now().UTC()
	url := s.versionManifestBase(ctx) + "/" + channel + "/latest-v2.manifest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "DupliConsole/0.1")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		_ = s.store.SetSetting(ctx, "version.error", "Could not reach the update channel")
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = s.store.SetSetting(ctx, "version.error", fmt.Sprintf("Update channel returned HTTP %d", resp.StatusCode))
		return fmt.Errorf("update channel returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return err
	}
	manifest, err := parseVersionManifest(raw)
	if err != nil {
		_ = s.store.SetSetting(ctx, "version.error", err.Error())
		return err
	}
	_ = s.store.SetSetting(ctx, "version.latest", manifest.Version)
	_ = s.store.SetSetting(ctx, "version.latest_name", manifest.Displayname)
	_ = s.store.SetSetting(ctx, "version.release_time", manifest.ReleaseTime)
	_ = s.store.SetSetting(ctx, "version.checked_at", nowText(now))
	_ = s.store.SetSetting(ctx, "version.error", "")
	_ = s.store.AddEvent(ctx, "info", "system", "", fmt.Sprintf("Duplicati %s version on %s channel: %s", manifest.Displayname, channel, manifest.Version), now)
	return nil
}

func (s *Server) maybeRefreshVersionChannel(ctx context.Context, now time.Time) {
	channel := strings.TrimSpace(s.stringSetting(ctx, "version.channel"))
	if channel == "" || !versionChannels[channel] {
		return
	}
	hours := 24
	if raw := strings.TrimSpace(s.stringSetting(ctx, "version.auto_refresh_hours")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 && n <= 720 {
			hours = n
		}
	}
	if hours == 0 {
		return
	}
	if checked := s.stringSetting(ctx, "version.checked_at"); checked != "" {
		if t := parseTime(checked); !t.IsZero() && now.Sub(t) < time.Duration(hours)*time.Hour {
			return
		}
	}
	if err := s.refreshVersionChannel(ctx, channel); err != nil {
		s.log.Warn("refresh Duplicati version channel", "channel", channel, "err", err)
	}
}

func versionParts(v string) []int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	var out []int
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			if n, err := strconv.Atoi(cur.String()); err == nil {
				out = append(out, n)
			}
			cur.Reset()
		}
	}
	for _, r := range v {
		if r >= '0' && r <= '9' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// versionOlder reports whether server < latest by numeric version parts.
func versionOlder(server, latest string) bool {
	if strings.TrimSpace(server) == "" || strings.TrimSpace(latest) == "" {
		return false
	}
	a, b := versionParts(server), versionParts(latest)
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return true
		}
		if av > bv {
			return false
		}
	}
	return false
}

type versionSettingsView struct {
	Channel       string
	AutoHours     int
	Latest        string
	LatestName    string
	ReleaseTime   string
	CheckedAt     string
	Error         string
	Channels      []string
	OutdatedCount int
}

func (s *Server) versionSettings(ctx context.Context, machines []Machine) versionSettingsView {
	channel := defaultString(s.stringSetting(ctx, "version.channel"), "stable")
	hours := 24
	if raw := s.stringSetting(ctx, "version.auto_refresh_hours"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 && n <= 720 {
			hours = n
		}
	}
	v := versionSettingsView{
		Channel: channel, AutoHours: hours,
		Latest:      s.stringSetting(ctx, "version.latest"),
		LatestName:  s.stringSetting(ctx, "version.latest_name"),
		ReleaseTime: s.stringSetting(ctx, "version.release_time"),
		CheckedAt:   s.stringSetting(ctx, "version.checked_at"),
		Error:       s.stringSetting(ctx, "version.error"),
		Channels:    []string{"stable", "beta", "canary", "experimental", "debug"},
	}
	for _, m := range machines {
		if m.Status == StatusActive && versionOlder(m.Version, v.Latest) {
			v.OutdatedCount++
		}
	}
	return v
}

func (s *Server) handleVersionSettings(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	channel := strings.TrimSpace(r.PostForm.Get("version_channel"))
	if !versionChannels[channel] {
		s.redirect(w, r, "/settings#version", map[string][]string{"err": {"version_invalid"}})
		return
	}
	hours, err := strconv.Atoi(defaultString(strings.TrimSpace(r.PostForm.Get("version_auto_hours")), "24"))
	if err != nil || hours < 0 || hours > 720 {
		s.redirect(w, r, "/settings#version", map[string][]string{"err": {"version_invalid"}})
		return
	}
	if err := s.store.SetSetting(ctx, "version.channel", channel); err != nil {
		s.pageLoadError(w, r, "save version channel", err)
		return
	}
	if err := s.store.SetSetting(ctx, "version.auto_refresh_hours", strconv.Itoa(hours)); err != nil {
		s.pageLoadError(w, r, "save version refresh", err)
		return
	}
	s.redirect(w, r, "/settings#version", map[string][]string{"ok": {"version_saved"}})
}

func (s *Server) handleVersionRefresh(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	channel := strings.TrimSpace(r.PostForm.Get("version_channel"))
	if channel == "" {
		channel = defaultString(s.stringSetting(ctx, "version.channel"), "stable")
	}
	if !versionChannels[channel] {
		s.redirect(w, r, "/settings#version", map[string][]string{"err": {"version_invalid"}})
		return
	}
	if err := s.refreshVersionChannel(ctx, channel); err != nil {
		s.log.Warn("manual version channel refresh failed", "channel", channel, "err", err)
		s.redirect(w, r, "/settings#version", map[string][]string{"err": {"version_refresh_failed"}})
		return
	}
	s.redirect(w, r, "/settings#version", map[string][]string{"ok": {"version_refreshed"}})
}

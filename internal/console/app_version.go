package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

// AppVersion is the console version. Release builds override it with -ldflags -X.
var AppVersion = "0.1.0"

const (
	consoleImageRef            = "ghcr.io/itsjuoum/dupliconsole:latest"
	consoleImageRepository     = "itsjuoum/dupliconsole"
	consoleImageTag            = "latest"
	defaultConsoleRegistryBase = "https://ghcr.io"
)

type registryToken struct {
	Token       string `json:"token"`
	AccessToken string `json:"access_token"`
}

type registryManifest struct {
	MediaType string `json:"mediaType"`
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform *struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
	Config struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Annotations map[string]string `json:"annotations"`
}

type imageConfig struct {
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"config"`
}

func (s *Server) consoleRegistryBase(ctx context.Context) string {
	if base := strings.TrimSpace(s.stringSetting(ctx, "console_version.registry_base")); base != "" {
		return strings.TrimRight(base, "/")
	}
	return defaultConsoleRegistryBase
}

func fetchLatestConsoleVersion(ctx context.Context, registryBase, repo, tag, goos, goarch string) (string, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	token, err := fetchRegistryToken(ctx, client, registryBase, repo)
	if err != nil {
		return "", err
	}

	manifestURL := registryBase + "/v2/" + repo + "/manifests/" + url.PathEscape(tag)
	indexAccept := strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", ")
	var manifest registryManifest
	if err := registryGetJSON(ctx, client, manifestURL, token, indexAccept, 512<<10, &manifest); err != nil {
		return "", err
	}
	if len(manifest.Manifests) > 0 {
		digest := ""
		for _, candidate := range manifest.Manifests {
			if candidate.Platform != nil && candidate.Platform.OS == goos && candidate.Platform.Architecture == goarch && candidate.Digest != "" {
				digest = candidate.Digest
				break
			}
		}
		if digest == "" {
			for _, candidate := range manifest.Manifests {
				if candidate.Digest != "" {
					digest = candidate.Digest
					break
				}
			}
		}
		if digest == "" {
			return "", errors.New("container image index did not contain a runnable manifest")
		}
		var selected registryManifest
		manifestAccept := "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
		if err := registryGetJSON(ctx, client, registryBase+"/v2/"+repo+"/manifests/"+url.PathEscape(digest), token, manifestAccept, 512<<10, &selected); err != nil {
			return "", err
		}
		manifest = selected
	}

	version := ""
	if manifest.Config.Digest != "" {
		var cfg imageConfig
		if err := registryGetJSON(ctx, client, registryBase+"/v2/"+repo+"/blobs/"+url.PathEscape(manifest.Config.Digest), token, "*/*", 512<<10, &cfg); err != nil {
			return "", err
		}
		version = strings.TrimSpace(cfg.Config.Labels["org.opencontainers.image.version"])
		if version == "" {
			version = strings.TrimSpace(cfg.Config.Labels["version"])
		}
	}
	if version == "" {
		version = strings.TrimSpace(manifest.Annotations["org.opencontainers.image.version"])
	}
	if version == "" {
		return "", errors.New("container image does not declare org.opencontainers.image.version")
	}
	return version, nil
}

func fetchRegistryToken(ctx context.Context, client *http.Client, registryBase, repo string) (string, error) {
	query := url.Values{}
	query.Set("service", "ghcr.io")
	query.Set("scope", "repository:"+repo+":pull")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, registryBase+"/token?"+query.Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "DupliConsole/"+AppVersion)
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("Could not reach the container registry")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Container registry authentication returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	var token registryToken
	if err := json.Unmarshal(raw, &token); err != nil {
		return "", errors.New("Container registry returned an invalid token response")
	}
	out := strings.TrimSpace(defaultString(token.Token, token.AccessToken))
	if out == "" {
		return "", errors.New("Container registry returned an empty token")
	}
	return out, nil
}

func registryGetJSON(ctx context.Context, client *http.Client, target, token, accept string, limit int64, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "DupliConsole/"+AppVersion)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", accept)
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("Could not reach the container registry")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Container image request returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("Container registry returned an invalid image response")
	}
	return nil
}

func (s *Server) refreshConsoleVersion(ctx context.Context) error {
	now := time.Now().UTC()
	if err := s.store.SetSetting(ctx, "console_version.checked_at", nowText(now)); err != nil {
		return err
	}
	latest, err := fetchLatestConsoleVersion(ctx, s.consoleRegistryBase(ctx), consoleImageRepository, consoleImageTag, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		_ = s.store.SetSetting(ctx, "console_version.error", err.Error())
		return err
	}
	if err := s.store.SetSetting(ctx, "console_version.latest", latest); err != nil {
		return err
	}
	_ = s.store.SetSetting(ctx, "console_version.error", "")
	return nil
}

func (s *Server) maybeRefreshConsoleVersion(ctx context.Context, now time.Time) {
	if checked := s.stringSetting(ctx, "console_version.checked_at"); checked != "" {
		if t := parseTime(checked); !t.IsZero() && now.Sub(t) < 24*time.Hour {
			return
		}
	}
	if err := s.refreshConsoleVersion(ctx); err != nil {
		s.log.Warn("refresh DupliConsole version", "err", err)
	}
}

type consoleVersionView struct {
	Current         string
	Latest          string
	CheckedAt       string
	Error           string
	UpdateAvailable bool
	Image           string
}

func (s *Server) consoleVersionSettings(ctx context.Context) consoleVersionView {
	latest := strings.TrimSpace(s.stringSetting(ctx, "console_version.latest"))
	return consoleVersionView{
		Current: AppVersion, Latest: latest,
		CheckedAt:       s.stringSetting(ctx, "console_version.checked_at"),
		Error:           s.stringSetting(ctx, "console_version.error"),
		UpdateAvailable: versionOlder(AppVersion, latest),
		Image:           consoleImageRef,
	}
}

func (s *Server) handleConsoleVersionRefresh(w http.ResponseWriter, r *http.Request, _ Session) {
	if err := s.refreshConsoleVersion(r.Context()); err != nil {
		s.log.Warn("manual DupliConsole version refresh failed", "err", err)
		s.redirect(w, r, "/settings#console-version", map[string][]string{"err": {"console_version_refresh_failed"}})
		return
	}
	s.redirect(w, r, "/settings#console-version", map[string][]string{"ok": {"console_version_refreshed"}})
}

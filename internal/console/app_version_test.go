package console

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchLatestConsoleVersionSelectsPlatformFromIndex(t *testing.T) {
	var selected string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			if r.URL.Query().Get("scope") != "repository:itsjuoum/dupliconsole:pull" {
				t.Errorf("token scope = %q", r.URL.Query().Get("scope"))
			}
			_, _ = w.Write([]byte(`{"token":"registry-token"}`))
		case r.URL.Path == "/v2/itsjuoum/dupliconsole/manifests/latest":
			if r.Header.Get("Authorization") != "Bearer registry-token" {
				t.Errorf("manifest auth = %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"manifests":[{"digest":"sha256:amd","platform":{"os":"linux","architecture":"amd64"}},{"digest":"sha256:arm","platform":{"os":"linux","architecture":"arm64"}}]}`))
		case strings.HasPrefix(r.URL.Path, "/v2/itsjuoum/dupliconsole/manifests/"):
			selected = strings.TrimPrefix(r.URL.Path, "/v2/itsjuoum/dupliconsole/manifests/")
			_, _ = w.Write([]byte(`{"config":{"digest":"sha256:cfg"}}`))
		case r.URL.Path == "/v2/itsjuoum/dupliconsole/blobs/sha256:cfg":
			_, _ = w.Write([]byte(`{"config":{"Labels":{"org.opencontainers.image.version":"0.2.0"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	got, err := fetchLatestConsoleVersion(context.Background(), fake.URL, consoleImageRepository, consoleImageTag, "linux", "arm64")
	if err != nil || got != "0.2.0" {
		t.Fatalf("latest version = %q err=%v", got, err)
	}
	if selected != "sha256:arm" {
		t.Fatalf("selected manifest = %q", selected)
	}
}

func TestConsoleVersionCheckAndSidebarLinks(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_, _ = w.Write([]byte(`{"token":"registry-token"}`))
		case "/v2/itsjuoum/dupliconsole/manifests/latest":
			_, _ = w.Write([]byte(`{"config":{"digest":"sha256:cfg"}}`))
		case "/v2/itsjuoum/dupliconsole/blobs/sha256:cfg":
			_, _ = w.Write([]byte(`{"config":{"Labels":{"org.opencontainers.image.version":"0.2.0"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	a := newTestApp(t, "")
	a.setupAdmin()
	if err := a.store.SetSetting(context.Background(), "console_version.registry_base", fake.URL); err != nil {
		t.Fatal(err)
	}
	resp, page := a.postForm("/settings/console-version/refresh", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "DupliConsole version check refreshed") ||
		!strings.Contains(string(page), "Update 0.2.0") || !strings.Contains(string(page), "v"+AppVersion) ||
		!strings.Contains(string(page), "ghcr.io/itsjuoum/dupliconsole:latest") {
		t.Fatalf("console version refresh = %d %.500s", resp.StatusCode, page)
	}
	if got, _, _ := a.store.GetSetting(context.Background(), "console_version.latest"); got != "0.2.0" {
		t.Fatalf("stored latest version = %q", got)
	}
	resp, page = a.get("/")
	if resp.StatusCode != http.StatusOK ||
		!strings.Contains(string(page), "DupliConsole v"+AppVersion) ||
		!strings.Contains(string(page), "v0.2.0 available") ||
		!strings.Contains(string(page), "https://github.com/itsjuoum/dupliconsole/issues/new/choose") ||
		!strings.Contains(string(page), `class="nav-item" href="https://github.com/itsjuoum/dupliconsole"`) ||
		!strings.Contains(string(page), "Report an issue") ||
		!strings.Contains(string(page), "https://juoum.pt/?utm_source=dupliconsole") {
		t.Fatalf("sidebar version, issue links or footer credit missing: %d", resp.StatusCode)
	}

	// Registry errors are stored, reported through the flash message and shown on settings.
	a.store.SetSetting(context.Background(), "console_version.registry_base", fmt.Sprintf("%s/denied", fake.URL))
	resp, page = a.postForm("/settings/console-version/refresh", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Could not read the DupliConsole image manifest") ||
		!strings.Contains(string(page), "HTTP 404") {
		t.Fatalf("console version error = %d %.500s", resp.StatusCode, page)
	}
}

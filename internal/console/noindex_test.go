package console

import (
	"net/http"
	"strings"
	"testing"
)

func TestAppIsNotIndexedBySearchEngines(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()

	resp, body := a.get("/robots.txt")
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/plain") ||
		strings.TrimSpace(string(body)) != "User-agent: *\nDisallow: /" {
		t.Fatalf("robots.txt = %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	for _, path := range []string{"/login", "/healthz", "/static/app.css", "/preferences"} {
		resp, body := a.get(path)
		if resp.StatusCode == http.StatusNotFound {
			t.Fatalf("%s returned 404", path)
		}
		if got := resp.Header.Get("X-Robots-Tag"); got != "noindex, nofollow, noarchive" {
			t.Fatalf("%s X-Robots-Tag = %q", path, got)
		}
		if path == "/preferences" && !strings.Contains(string(body), `<meta name="robots" content="noindex, nofollow, noarchive">`) {
			t.Fatal("HTML pages missing robots meta tag")
		}
	}
}

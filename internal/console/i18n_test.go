package console

import (
	"context"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLocalizationCatalogsAndLanguagePreference(t *testing.T) {
	// Every supported locale must cover the complete core key set.
	for _, pageCatalog := range []map[string]map[string]string{localeTranslations, localePageTranslations, localeDetailTranslations, localeUITranslations} {
		enKeys := pageCatalog["en"]
		if len(enKeys) == 0 {
			t.Fatal("empty English catalog")
		}
		for _, code := range localeCatalogOrder {
			catalog := pageCatalog[code]
			if catalog == nil {
				t.Fatalf("missing locale catalog %q", code)
			}
			for key := range enKeys {
				if strings.TrimSpace(catalog[key]) == "" {
					t.Errorf("locale %q missing translation for %q", code, key)
				}
			}
		}
	}
	for _, code := range localeCatalogOrder {
		if localeCatalogNames[code] == "" {
			t.Errorf("locale %q missing display name", code)
		}
	}
	if got := translateText("xx", "nav.overview"); got != "Overview" {
		t.Fatalf("unknown locale fallback = %q", got)
	}
	if got := translateText("fr", "missing.key"); got != "missing.key" {
		t.Fatalf("missing key fallback = %q", got)
	}
	if got := negotiateLanguage(mustRequest("Accept-Language", "de-DE,de;q=0.9,en;q=0.5")); got != "de" {
		t.Fatalf("Accept-Language de = %q", got)
	}
	if got := negotiateLanguage(mustRequest("Accept-Language", "zh-Hans-CN,zh;q=0.9")); got != "zh-CN" {
		t.Fatalf("Accept-Language zh = %q", got)
	}
	if got := negotiateLanguage(mustRequest("Accept-Language", "pt-PT,pt;q=0.8")); got != "pt-PT" {
		t.Fatalf("Accept-Language pt-PT = %q", got)
	}
	if got := negotiateLanguage(mustRequest("Accept-Language", "pt-BR,pt;q=0.8")); got != "pt-PT" {
		t.Fatalf("Accept-Language legacy pt-BR should map to pt-PT, got %q", got)
	}
	if got := negotiateLanguage(mustRequest("Accept-Language", "ja-JP,ja;q=0.9")); got != "en" {
		t.Fatalf("Accept-Language fallback = %q", got)
	}

	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	resp, page := a.postForm("/preferences", map[string][]string{
		"theme": {"system"}, "density": {"comfortable"}, "language": {"fr"}, "landing": {"dashboard"}, "table_rows": {"200"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), translateText("fr", "Display preferences saved.")) {
		t.Fatalf("save language = %d %.300s", resp.StatusCode, page)
	}
	if !strings.Contains(string(page), `lang="fr"`) || !strings.Contains(string(page), "Aperçu") || !strings.Contains(string(page), "Préférences") || !strings.Contains(string(page), "Enregistrer les préférences") {
		t.Fatalf("French preferences shell missing translations")
	}
	// Language select offers every supported locale.
	for _, code := range localeCatalogOrder {
		if !strings.Contains(string(page), `value="`+code+`"`) {
			t.Fatalf("language select missing %q", code)
		}
	}
	prefs, _ := a.store.GetUserPreferences(ctx, 1)
	if prefs.Language != "fr" {
		t.Fatalf("stored language = %q", prefs.Language)
	}
	// Legacy Brazilian preference values normalize to European Portuguese.
	if err := a.store.SaveUserPreferences(ctx, UserPreferences{UserID: 1, Theme: "system", Density: "comfortable", Language: "pt-BR", Landing: "dashboard", TableRows: 200}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if prefs, _ := a.store.GetUserPreferences(ctx, 1); prefs.Language != "pt-PT" {
		t.Fatalf("legacy pt-BR normalized to %q, want pt-PT", prefs.Language)
	}
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	translationNow := time.Now().UTC()
	if _, err := a.store.CreateTeam(ctx, "Translation Team", translationNow); err != nil {
		t.Fatal(err)
	}
	tm := seedMachine(t, a.store, translationNow.Add(-4*time.Hour), "translation-machine", "Translation NAS")
	ingestCaseRun(t, a, tm, "DB-T", "Translated Docs", "Fatal", translationNow.Add(-3*time.Hour))
	truns, _ := a.store.ListRuns(ctx, RunFilter{MachineID: tm.ID, Limit: 1})
	if len(truns) != 1 {
		t.Fatal("translation test run missing")
	}
	tcases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	if len(tcases) != 1 {
		t.Fatal("translation test case missing")
	}
	// Each locale renders its own html lang and translated navigation/page labels.
	for _, code := range localeCatalogOrder {
		if err := a.store.SaveUserPreferences(ctx, UserPreferences{
			UserID: 1, Theme: "system", Density: "comfortable", Language: code, Landing: "dashboard", TableRows: 200,
		}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		resp, body := a.get("/preferences")
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `lang="`+code+`"`) {
			t.Fatalf("locale %s shell = %d", code, resp.StatusCode)
		}
		want := localeTranslations[code]["nav.preferences"]
		if want == "" || !strings.Contains(string(body), want) {
			t.Fatalf("locale %s missing translated nav/preferences %q", code, want)
		}
		pageChecks := []struct {
			path string
			keys []string
		}{
			{"/", []string{"dashboard.active_jobs", "dashboard.recent_runs"}},
			{"/machines", []string{"machines.columns", "common.export_csv"}},
			{"/jobs", []string{"jobs.heading", "common.apply_filters", "common.backup_job"}},
			{"/alerts", []string{"alerts.heading", "alerts.history"}},
			{"/cases", []string{"cases.heading", "cases.open", "cases.all"}},
			{"/machines/" + tm.ID, []string{"machine.details", "machine.profile", "machine.runs"}},
			{"/jobs/" + truns[0].ID, []string{"job.run_details", "job.final_report", "job.rule"}},
			{"/cases/" + itoa(tcases[0].ID), []string{"case.details", "case.history", "case.related_alerts"}},
			{"/settings", []string{"settings.notifications", "settings.daily_summary", "settings.sso", "settings.psa", "settings.confidential", "settings.version", "settings.enrollment", "settings.retention", "settings.database", "settings.read_api", "DupliConsole version"}},
			{"/users", []string{"Add people", "Add user", "Access restrictions"}},
			{"/teams", []string{"Add team", "Shared machine access"}},
			{"/organizations", []string{"Organization hierarchy", "Add organization"}},
		}
		for _, check := range pageChecks {
			presp, pbody := a.get(check.path)
			if presp.StatusCode != http.StatusOK {
				t.Fatalf("locale %s page %s = %d", code, check.path, presp.StatusCode)
			}
			pbodyText := html.UnescapeString(string(pbody))
			jsCopied := html.EscapeString(translateText(code, "js.copied"))
			if !strings.Contains(string(pbody), `data-js-copied="`+jsCopied+`"`) {
				t.Fatalf("locale %s page %s missing localized JS copied message", code, check.path)
			}
			for _, key := range check.keys {
				expected := translateText(code, key)
				if expected == "" || (expected == key && code != "en") || !strings.Contains(pbodyText, expected) {
					t.Fatalf("locale %s page %s missing %s=%q", code, check.path, key, expected)
				}
			}
		}
	}

	// Anonymous auth pages negotiate the browser language.
	anon := newBrowserClient(t)
	req, _ := http.NewRequest(http.MethodGet, a.url("/login"), nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	loginResp, err := anon.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readAll(t, loginResp)
	if loginResp.StatusCode != http.StatusOK || !strings.Contains(string(loginBody), `lang="de"`) || !strings.Contains(string(loginBody), "Anmelden") {
		t.Fatalf("German login page = %d", loginResp.StatusCode)
	}
	hindiClient := newBrowserClient(t)
	hreq, _ := http.NewRequest(http.MethodGet, a.url("/login"), nil)
	hreq.Header.Set("Accept-Language", "hi-IN,hi;q=0.9")
	hresp, err := hindiClient.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	hbody := readAll(t, hresp)
	if hresp.StatusCode != http.StatusOK || !strings.Contains(string(hbody), `lang="hi"`) || !strings.Contains(string(hbody), "साइन इन करें") {
		t.Fatalf("Hindi login page = %d", hresp.StatusCode)
	}
}

func TestUITranslationCatalogCoversTemplatesAndFlash(t *testing.T) {
	re := regexp.MustCompile(`\{\{\$\.T\s+("(?:[^"\\]|\\.)*")\}\}`)
	entries, err := webFS.ReadDir("web/templates")
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".html") {
			continue
		}
		raw, err := webFS.ReadFile("web/templates/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range re.FindAllSubmatch(raw, -1) {
			key, err := strconv.Unquote(string(match[1]))
			if err != nil {
				t.Fatalf("%s: bad translation string %s: %v", entry.Name(), match[1], err)
			}
			keys[key] = true
		}
	}
	if len(keys) < 100 {
		t.Fatalf("only found %d template translation keys", len(keys))
	}
	for _, code := range localeCatalogOrder {
		catalog := localeUITranslations[code]
		for key := range keys {
			if strings.TrimSpace(catalog[key]) == "" {
				t.Errorf("locale %q missing UI template key %q", code, key)
			}
		}
		for codeName, msg := range noticeText {
			if strings.TrimSpace(catalog[msg]) == "" {
				t.Errorf("locale %q missing notice %s: %q", code, codeName, msg)
			}
		}
		for codeName, msg := range errorText {
			if strings.TrimSpace(catalog[msg]) == "" {
				t.Errorf("locale %q missing error %s: %q", code, codeName, msg)
			}
		}
	}
}

func mustRequest(header, value string) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(header, value)
	return req
}

func readAll(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			return out
		}
	}
}

package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func ingestJobsRun(t *testing.T, a *testApp, m Machine, backupID, name, result string, at time.Time, duration time.Duration, sourceBytes, storageBytes, uploadedBytes int64) {
	t.Helper()
	payload := completionPayload(m.ReportedMachineID, m.MachineName, backupID, name, result, at)
	data := payload["Data"].(map[string]any)
	data["EndTime"] = at.Add(duration).Format(time.RFC3339Nano)
	data["SizeOfExaminedFiles"] = sourceBytes
	stats := data["BackendStatistics"].(map[string]any)
	stats["KnownFileSize"] = storageBytes
	stats["BytesUploaded"] = uploadedBytes
	if result == "Success" {
		data["WarningsActualLength"], data["Warnings"] = 0, []string{}
	}
	body, _ := json.Marshal(payload)
	if _, _, err := a.store.IngestCompletion(context.Background(), m.ID, body, at.Add(duration+time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestJobsSearchGroupSortAndExportParity(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	seedAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ma := seedMachine(t, a.store, seedAt, "jobs-a", "Export A")
	mb := seedMachine(t, a.store, seedAt, "jobs-b", "Export B")
	if err := a.store.SetMachineProfile(ctx, ma.ID, "", "", "Servers"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineProfile(ctx, mb.ID, "", "", "Laptops"); err != nil {
		t.Fatal(err)
	}
	base := seedAt.Add(time.Hour)
	ingestJobsRun(t, a, ma, "DB-1", "Alpha Docs", "Success", base, 10*time.Minute, 1000, 2000, 100)
	ingestJobsRun(t, a, mb, "DB-2", "Beta Photos", "Fatal", base.Add(time.Hour), 20*time.Minute, 5000, 9000, 900)
	ingestJobsRun(t, a, ma, "DB-3", "Gamma Music", "Warning", base.Add(2*time.Hour), 5*time.Minute, 3000, 3000, 50)

	orderOf := func(body []byte, names ...string) []int {
		t.Helper()
		out := make([]int, len(names))
		for i, n := range names {
			out[i] = strings.Index(string(body), n)
			if out[i] < 0 {
				t.Fatalf("missing %q in body", n)
			}
		}
		return out
	}
	exportCount := func(query string) int {
		t.Helper()
		resp, body := a.get("/export/jobs.json" + query)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("export %s = %d", query, resp.StatusCode)
		}
		var out struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out.Count
	}

	// Search matches backup name, machine name and id on both page and export.
	resp, page := a.get("/jobs?search=beta")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Alpha Docs") || !strings.Contains(string(page), "Beta Photos") {
		t.Fatalf("search page = %d", resp.StatusCode)
	}
	if got := exportCount("?search=beta"); got != 1 {
		t.Fatalf("search export count = %d", got)
	}
	resp, page = a.get("/jobs?search=Export%20A")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Beta Photos") || !strings.Contains(string(page), "Gamma Music") {
		t.Fatalf("machine search page = %d", resp.StatusCode)
	}

	// Group filter limits page and export to that group's machines.
	resp, page = a.get("/jobs?group=Servers")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Beta Photos") || !strings.Contains(string(page), "Alpha Docs") || !strings.Contains(string(page), "Gamma Music") {
		t.Fatalf("group page = %d", resp.StatusCode)
	}
	if got := exportCount("?group=Servers"); got != 2 {
		t.Fatalf("group export count = %d", got)
	}
	if got := exportCount("?group=Laptops"); got != 1 {
		t.Fatalf("laptops export count = %d", got)
	}
	if got := exportCount("?group=Servers&machine=" + mb.ID); got != 0 {
		t.Fatalf("machine outside group export count = %d", got)
	}

	// Sorting works on the page and is reflected in export links.
	sortCases := []struct {
		sort  string
		order []string
	}{
		{"oldest", []string{"Alpha Docs", "Beta Photos", "Gamma Music"}},
		{"duration", []string{"Beta Photos", "Alpha Docs", "Gamma Music"}},
		{"storage", []string{"Beta Photos", "Gamma Music", "Alpha Docs"}},
		{"uploaded", []string{"Beta Photos", "Alpha Docs", "Gamma Music"}},
		{"backup", []string{"Alpha Docs", "Beta Photos", "Gamma Music"}},
		{"status", []string{"Beta Photos", "Alpha Docs", "Gamma Music"}},
		{"machine", []string{"Gamma Music", "Alpha Docs", "Beta Photos"}},
	}
	for _, tc := range sortCases {
		resp, page := a.get("/jobs?sort=" + tc.sort)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("sort %s page = %d", tc.sort, resp.StatusCode)
		}
		idx := orderOf(page, tc.order...)
		for i := 1; i < len(idx); i++ {
			if idx[i-1] > idx[i] {
				t.Fatalf("sort %s order %v positions %v", tc.sort, tc.order, idx)
			}
		}
		if !strings.Contains(string(page), "/export/jobs.csv?sort="+tc.sort) {
			t.Fatalf("sort %s export link missing sort", tc.sort)
		}
	}

	// Filtered export keeps search/sort, and restricted viewers cannot cross groups.
	resp, body := a.get("/export/jobs.csv?group=Servers&sort=duration")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("filtered export = %d", resp.StatusCode)
	}
	alphaAt, gammaAt := strings.Index(string(body), "Alpha Docs"), strings.Index(string(body), "Gamma Music")
	if alphaAt < 0 || gammaAt < 0 || alphaAt > gammaAt {
		t.Fatalf("filtered export order alpha=%d gamma=%d body=%s", alphaAt, gammaAt, body)
	}

	hash, err := hashPassword("reader-password")
	if err != nil {
		t.Fatal(err)
	}
	user, err := a.store.CreateUser(ctx, "jobsreader", hash, RoleUser, seedAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetUserGrants(ctx, user.ID, nil, []string{ma.ID}); err != nil {
		t.Fatal(err)
	}
	client := newBrowserClient(t)
	loginTestClient(t, a, client, "jobsreader", "reader-password")
	resp, body = clientGet(t, client, a.url("/export/jobs.json?group=Laptops"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restricted group export = %d", resp.StatusCode)
	}
	var restricted struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(body, &restricted); err != nil || restricted.Count != 0 {
		t.Fatalf("restricted group export leaked: %s", body)
	}
	resp, page = clientGet(t, client, a.url("/jobs?group=Servers"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "Beta Photos") || !strings.Contains(string(page), "Alpha Docs") {
		t.Fatalf("restricted jobs page = %d", resp.StatusCode)
	}
}

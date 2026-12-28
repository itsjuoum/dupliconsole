package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

var apiKeyPattern = regexp.MustCompile(`id="new-api-key"[^>]*value="([^"]+)"`)

func createAPIKeyViaUI(t *testing.T, a *testApp, values map[string][]string) string {
	t.Helper()
	resp, page := a.postForm("/settings/api-keys", values, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "API key ready") {
		t.Fatalf("create API key failed: %d %.300s", resp.StatusCode, page)
	}
	m := apiKeyPattern.FindSubmatch(page)
	if m == nil {
		t.Fatal("API key not shown once")
	}
	return string(m[1])
}

func TestUploadAPIKeysScopeLimitAndEnforcement(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "upload-machine", "Upload Box")
	other := seedMachine(t, a.store, t0, "upload-other", "Other Box")

	// Create an upload-only key limited to this machine.
	uploadKey := createAPIKeyViaUI(t, a, map[string][]string{
		"label": {"Laptop upload"}, "scope": {"upload"}, "rate_limit_per_minute": {"0"},
		"key_machines": {m.ID},
	})
	if !strings.HasPrefix(uploadKey, "dcr_") {
		t.Fatalf("upload key = %q", uploadKey)
	}
	report, _ := json.Marshal(completionPayload("upload-machine", "Upload Box", "DB-1", "Docs", "Success", t0))
	var mp map[string]any
	_ = json.Unmarshal(report, &mp)
	mp["Data"].(map[string]any)["WarningsActualLength"], mp["Data"].(map[string]any)["Warnings"] = 0, []string{}
	report, _ = json.Marshal(mp)
	postUpload := func(key, machineID string, body []byte) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, a.url("/api/v1/upload?api_key="+key+"&machine="+machineID), bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, b
	}
	resp, body := postUpload(uploadKey, m.ID, report)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"imported":1`) {
		t.Fatalf("upload report: %d %s", resp.StatusCode, body)
	}
	runs, _ := a.store.ListRuns(ctx, RunFilter{MachineID: m.ID, Limit: 10})
	if len(runs) != 1 || runs[0].BackupID != "DB-1" {
		t.Fatalf("uploaded runs = %+v", runs)
	}
	// Replaying the same report is idempotent.
	resp, body = postUpload(uploadKey, m.ID, report)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"skipped":1`) {
		t.Fatalf("replayed upload: %d %s", resp.StatusCode, body)
	}
	// Machine scope is enforced.
	otherReport, _ := json.Marshal(completionPayload("upload-other", "Other Box", "DB-2", "Other", "Success", t0))
	resp, body = postUpload(uploadKey, other.ID, otherReport)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope upload = %d %s", resp.StatusCode, body)
	}
	// Upload key cannot use read endpoints.
	resp, _ = http.Get(a.url("/api/v1/jobs?api_key=" + uploadKey))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("upload key read status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Read key cannot upload.
	readKey := createAPIKeyViaUI(t, a, map[string][]string{"label": {"Read only"}, "scope": {"read"}})
	resp, _ = postUpload(readKey, m.ID, report)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("read key upload status = %d", resp.StatusCode)
	}

	// Read+upload key can read and upload, and rate limit is enforced.
	bothKey := createAPIKeyViaUI(t, a, map[string][]string{
		"label": {"Both"}, "scope": {"read_upload"}, "rate_limit_per_minute": {"1"}, "key_machines": {m.ID},
	})
	resp, _ = http.Get(a.url("/api/v1/jobs?api_key=" + bothKey))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read_upload read status = %d", resp.StatusCode)
	}
	resp.Body.Close()
	// The read consumed the one request in this minute, so upload is limited.
	resp, body = postUpload(bothKey, m.ID, report)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rate limit upload = %d %s", resp.StatusCode, body)
	}

	// A flat Duplicati LogData report can also be uploaded under a default backup id.
	flatKey := createAPIKeyViaUI(t, a, map[string][]string{"label": {"Flat"}, "scope": {"upload"}})
	flat, _ := json.Marshal(map[string]any{
		"MainOperation": "Backup", "ParsedResult": "Success",
		"BeginTime": t0.Add(2 * time.Hour).Format(time.RFC3339Nano), "EndTime": t0.Add(2*time.Hour + time.Minute).Format(time.RFC3339Nano),
		"ExaminedFiles": 3, "SizeOfExaminedFiles": 100, "Warnings": []string{}, "Errors": []string{},
	})
	resp, body = postUpload(flatKey, m.ID, flat)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"imported":1`) {
		t.Fatalf("flat upload: %d %s", resp.StatusCode, body)
	}
}

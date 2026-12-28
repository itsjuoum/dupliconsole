package console

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestApplicationLogsViewerSearchExportAndAdminOnly(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	a.app.log.Warn("searchable log marker", "machine", "m-1", "count", 7)

	resp, page := a.get("/logs")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "searchable log marker") || !strings.Contains(string(page), "machine=m-1") {
		t.Fatalf("logs page = %d %.300s", resp.StatusCode, page)
	}
	resp, page = a.get("/logs?q=other-marker")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(page), "searchable log marker") || !strings.Contains(string(page), "No log entries match") {
		t.Fatalf("logs search = %d", resp.StatusCode)
	}
	resp, page = a.get("/logs?level=warning&q=searchable")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "searchable log marker") {
		t.Fatalf("logs level filter = %d", resp.StatusCode)
	}
	resp, body := a.get("/export/logs.csv")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "searchable log marker") || !strings.Contains(string(body), "machine=m-1") {
		t.Fatalf("logs csv export = %d %.200s", resp.StatusCode, body)
	}
	resp, body = a.get("/export/logs.json")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "searchable log marker") {
		t.Fatalf("logs json export = %d %.200s", resp.StatusCode, body)
	}

	hash, err := hashPassword("reader-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.CreateUser(ctx, "reader", hash, RoleUser, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	client := newBrowserClient(t)
	loginTestClient(t, a, client, "reader", "reader-password")
	resp, page = clientGet(t, client, a.url("/logs"))
	if resp.StatusCode != http.StatusForbidden || strings.Contains(string(page), "searchable log marker") {
		t.Fatalf("non-admin logs access = %d", resp.StatusCode)
	}
	resp, _ = clientGet(t, client, a.url("/export/logs.json"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin logs export = %d", resp.StatusCode)
	}
}

package console

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func auditInsertRun(t *testing.T, a *testApp, id, machineID, backupID, backupName, status string, at time.Time, source, storage, uploaded int64) {
	t.Helper()
	_, err := a.store.db.Exec(`INSERT INTO runs(id, machine_id, backup_id, backup_name, operation, started_at, ended_at, status, created_at, updated_at, bytes_total, storage_bytes, uploaded_bytes)
		VALUES(?, ?, ?, ?, 'Backup', ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, machineID, backupID, backupName, nowText(at), nowText(at.Add(time.Minute)), status, nowText(at), nowText(at.Add(time.Minute)), source, storage, uploaded)
	if err != nil {
		t.Fatal(err)
	}
}

func TestAuditScopedAPIKeyDoesNotExposePendingEnrollments(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	now := time.Now().UTC()
	m := seedMachine(t, a.store, now.Add(-time.Hour), "audit-scoped-key", "Scoped Box")
	_, token := createLinkViaUI(t, a, "Pending audit link", "1", true)
	resp, reg := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody("audit-pending", "Pending Audit Box"))
	if resp.StatusCode != http.StatusOK || reg.JWT != "" {
		t.Fatalf("pending enrollment registration = %d %+v", resp.StatusCode, reg)
	}
	key := createAPIKeyViaUI(t, a, map[string][]string{
		"label": {"Scoped read"}, "scope": {"read"}, "key_machines": {m.ID},
	})
	unrestrictedKey := createAPIKeyViaUI(t, a, map[string][]string{"label": {"Unrestricted read"}, "scope": {"read"}})
	for _, path := range []string{
		"/api/v1/overview?api_key=" + key, "/api/v1/machines?api_key=" + key,
		"/api/v1/overview?api_key=" + unrestrictedKey, "/api/v1/machines?api_key=" + unrestrictedKey,
	} {
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(a.url(path))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s = %d %s", path, resp.StatusCode, body)
		}
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatal(err)
		}
		if pending, _ := parsed["pending"].([]any); len(pending) != 0 {
			t.Fatalf("%s leaked pending enrollments: %s", path, body)
		}
		if machines, ok := parsed["machines"].(map[string]any); ok && machines["pending"].(float64) != 0 {
			t.Fatalf("%s reported pending count: %s", path, body)
		}
	}
}

func TestAuditBackupGrantsScopedSummariesAndLastBackup(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	m := seedMachine(t, a.store, now.Add(-3*time.Hour), "audit-grant-machine", "Grant Box")
	base := now.Add(-2 * time.Hour)
	for i := 0; i < 1005; i++ {
		source, storage := int64(10), int64(20)
		if i == 1004 {
			source, storage = 111, 222
		}
		auditInsertRun(t, a, fmt.Sprintf("audit-run-%d", i), m.ID, "DB-1", "Docs", RunSuccess, base.Add(time.Duration(i)*time.Second), source, storage, 1)
	}
	auditInsertRun(t, a, "audit-run-hidden", m.ID, "DB-2", "Photos", RunSuccess, base.Add(3000*time.Second), 999, 888, 50)

	hash, _ := hashPassword("audit-reader-pass")
	reader, err := a.store.CreateUser(ctx, "auditreader", hash, RoleUser, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetUserBackupGrants(ctx, reader.ID, []BackupGrant{{MachineID: m.ID, BackupID: "DB-1"}}); err != nil {
		t.Fatal(err)
	}
	client := newBrowserClient(t)
	loginTestClient(t, a, client, "auditreader", "audit-reader-pass")

	resp, body := clientGet(t, client, a.url("/api/summary"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("summary = %d %s", resp.StatusCode, body)
	}
	var summary map[string]any
	_ = json.Unmarshal(body, &summary)
	if summary["totalBackupJobs"].(float64) != 1 || summary["totalBackupSize"].(float64) != 111 ||
		summary["totalStorageUsed"].(float64) != 222 || summary["totalUploadedSize"].(float64) != 1005 {
		t.Fatalf("scoped summary = %s", body)
	}
	resp, body = clientGet(t, client, a.url("/api/v1/overview"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overview = %d %s", resp.StatusCode, body)
	}
	var overview map[string]any
	_ = json.Unmarshal(body, &overview)
	jobs := overview["jobs"].(map[string]any)
	if jobs["last24h"].(float64) != 1005 || jobs["success24h"].(float64) != 1005 {
		t.Fatalf("scoped overview counts = %s", body)
	}
	resp, body = clientGet(t, client, a.url("/api/lastbackup/Grant%20Box"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"name":"Docs"`) || !strings.Contains(string(body), `"storageSize":222`) || strings.Contains(string(body), "Photos") {
		t.Fatalf("backup-grant lastbackup = %d %s", resp.StatusCode, body)
	}

	emptyUser, _ := a.store.CreateUser(ctx, "auditnoaccess", hash, RoleUser, now)
	if err := a.store.SetUserBackupGrants(ctx, emptyUser.ID, []BackupGrant{{MachineID: m.ID, BackupID: "DB-3"}}); err != nil {
		t.Fatal(err)
	}
	emptyClient := newBrowserClient(t)
	loginTestClient(t, a, emptyClient, "auditnoaccess", "audit-reader-pass")
	resp, body = clientGet(t, emptyClient, a.url("/api/lastbackup/Grant%20Box"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"latest_backup":null`) {
		t.Fatalf("ungranted lastbackup = %d %s", resp.StatusCode, body)
	}
}

func TestAuditSSOUnverifiedEmailDoesNotLinkExistingAccount(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	mock := newMockOIDC(t, "console-client", "super-secret")
	resp, page := a.postForm("/settings/sso", ssoFormValues(mock, true, map[string][]string{
		"sso_client_secret": {"super-secret"},
	}), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "SSO settings saved") {
		t.Fatalf("save SSO settings = %d %.200s", resp.StatusCode, page)
	}
	admin, err := a.store.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetUserEmail(ctx, admin.ID, "victim@example.com"); err != nil {
		t.Fatal(err)
	}
	mock.setIdentity("sub-unverified", "victim@example.com", "attacker")
	mock.setEmailVerified(false)
	client := newBrowserClient(t)
	resp, body := clientGet(t, client, a.url("/sso/start?next=/machines"))
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/machines" {
		t.Fatalf("unverified SSO flow = %d path=%s %.300s", resp.StatusCode, resp.Request.URL.Path, body)
	}
	attacker, err := a.store.GetUserByUsername(ctx, "attacker")
	if err != nil || attacker.ID == admin.ID || attacker.Role != RoleUser || attacker.Email != "" {
		t.Fatalf("unverified email account = %+v err=%v adminID=%d", attacker, err, admin.ID)
	}
	var linkedID int64
	if err := a.store.db.QueryRow(`SELECT user_id FROM user_sso_identities WHERE issuer = ? AND subject = ?`, mock.server.URL, "sub-unverified").Scan(&linkedID); err != nil || linkedID != attacker.ID {
		t.Fatalf("identity linked to %d err=%v, want attacker %d", linkedID, err, attacker.ID)
	}

	// With auto-provision off, an unverified email must not match an existing local account.
	resp, page = a.postForm("/settings/sso", ssoFormValues(mock, true, map[string][]string{"sso_auto_provision": {"0"}}), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "SSO settings saved") {
		t.Fatalf("disable auto provision = %d %.200s", resp.StatusCode, page)
	}
	mock.setIdentity("sub-unverified-2", "victim@example.com", "attacker2")
	client2 := newBrowserClient(t)
	resp, body = clientGet(t, client2, a.url("/sso/start?next=/machines"))
	if resp.Request.URL.Path != "/login" || !strings.Contains(string(body), "No console account matches") {
		t.Fatalf("unverified email linked existing account = %d path=%s %.300s", resp.StatusCode, resp.Request.URL.Path, body)
	}
}

func TestAuditMergeMovesMachineGrantsAndAPIKeyScopes(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	target := seedMachine(t, a.store, t0, "merge-audit-target", "Target")
	source := seedMachine(t, a.store, t0, "merge-audit-source", "Source")
	hash, _ := hashPassword("audit-merge-pass")
	user, err := a.store.CreateUser(ctx, "mergeaudit", hash, RoleUser, t0)
	if err != nil {
		t.Fatal(err)
	}
	team, err := a.store.CreateTeam(ctx, "Merge audit team", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetUserGrants(ctx, user.ID, nil, []string{source.ID}); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetUserBackupGrants(ctx, user.ID, []BackupGrant{{MachineID: source.ID, BackupID: "DB-1"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.store.UpdateTeam(ctx, team.ID, team.Name, nil, nil, []string{source.ID}); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetTeamBackupGrants(ctx, team.ID, []BackupGrant{{MachineID: source.ID, BackupID: "DB-1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.CreateAPIKey(ctx, APIKey{Label: "Merge key", Prefix: "dcr_merge", Scope: "read", Machines: []string{source.ID, target.ID}}, sha256Hex("merge-raw-key"), t0); err != nil {
		t.Fatal(err)
	}
	if err := a.store.MergeMachines(ctx, source.ID, target.ID, t0); err != nil {
		t.Fatal(err)
	}
	grants, _ := a.store.ListUserGrants(ctx, user.ID)
	if len(grants) != 1 || grants[0].Scope != "machine" || grants[0].Value != target.ID {
		t.Fatalf("merged user grants = %+v", grants)
	}
	backupGrants, _ := a.store.ListUserBackupGrants(ctx, user.ID)
	if len(backupGrants) != 1 || backupGrants[0].MachineID != target.ID {
		t.Fatalf("merged user backup grants = %+v", backupGrants)
	}
	teamGrants, _ := a.store.TeamGrants(ctx, team.ID)
	if len(teamGrants) != 1 || teamGrants[0].Scope != "machine" || teamGrants[0].Value != target.ID {
		t.Fatalf("merged team grants = %+v", teamGrants)
	}
	teamBackupGrants, _ := a.store.ListTeamBackupGrants(ctx, team.ID)
	if len(teamBackupGrants) != 1 || teamBackupGrants[0].MachineID != target.ID {
		t.Fatalf("merged team backup grants = %+v", teamBackupGrants)
	}
	keys, _ := a.store.ListAPIKeys(ctx)
	if len(keys) != 1 || len(keys[0].Machines) != 1 || keys[0].Machines[0] != target.ID {
		t.Fatalf("merged API key scopes = %+v", keys)
	}
}

func TestAuditBackupConfigOrgIDPlaceholder(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	org, err := a.store.CreateOrganization(ctx, "Acme", DefaultOrganizationID, t0)
	if err != nil {
		t.Fatal(err)
	}
	m := seedMachine(t, a.store, t0, "audit-org-machine", "Org Box")
	if err := a.store.SetMachineOrganization(ctx, m.ID, org.ID); err != nil {
		t.Fatal(err)
	}
	m, err = a.store.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	resp, body := a.postForm("/configs", configFormValues("Org target", "s3://bucket/${orgid}/backups", "/data", "draft", "auto", ""), true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Backup configuration draft saved") {
		t.Fatalf("create org config = %d %.300s", resp.StatusCode, body)
	}
	configs, _ := a.store.ListBackupConfigs(ctx, false)
	var cfg BackupConfig
	for _, c := range configs {
		if c.Name == "Org target" {
			cfg = c
		}
	}
	if cfg.ID == 0 {
		t.Fatalf("org config missing: %+v", configs)
	}
	payload, missing, err := RenderBackupConfig(ctx, a.store, cfg, m)
	if err != nil || len(missing) != 0 {
		t.Fatalf("render config missing=%v err=%v", missing, err)
	}
	var structure struct {
		Backup struct {
			TargetURL string `json:"TargetURL"`
		} `json:"Backup"`
	}
	if err := json.Unmarshal([]byte(payload), &structure); err != nil {
		t.Fatal(err)
	}
	if structure.Backup.TargetURL != "s3://bucket/"+org.ID+"/backups" {
		t.Fatalf("rendered org placeholder = %q", structure.Backup.TargetURL)
	}
}

func TestAuditCSVFormulaCellsAreEscaped(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	if err := a.store.AddEvent(ctx, "info", "job", "", "=1+1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	resp, csvBody := a.get("/export/events.csv?q=1%2B1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(csvBody), "'=1+1") {
		t.Fatalf("csv formula escaping = %d %.200s", resp.StatusCode, csvBody)
	}
	resp, jsonBody := a.get("/export/events.json?q=1%2B1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(jsonBody), `"=1+1"`) || strings.Contains(string(jsonBody), `"'=1+1"`) {
		t.Fatalf("json export changed formula text = %d %.200s", resp.StatusCode, jsonBody)
	}
	for _, tc := range []struct{ in, want string }{
		{"=SUM(A1)", "'=SUM(A1)"}, {"+cmd", "'+cmd"}, {"-2+3", "'-2+3"}, {"@x", "'@x"}, {"\tx", "'\tx"}, {"\rx", "'\rx"}, {"plain", "plain"},
	} {
		if got := safeCSVCell(tc.in); got != tc.want {
			t.Fatalf("safeCSVCell(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}

func TestAuditApplyPendingRestorePreservesWALUntilSwap(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	old, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	seedMachine(t, old, t0, "audit-old-machine", "Old Box")
	snap, err := old.BackupSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restoreBytes, err := os.ReadFile(snap)
	_ = os.Remove(snap)
	if err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	if err := os.WriteFile(filepath.Join(dir, "dupliconsole.db-wal"), []byte("old-wal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dupliconsole.db-shm"), []byte("old-shm"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, pendingRestoreName), restoreBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyPendingRestore(dir); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(filepath.Join(dir, "dupliconsole.db"+suffix)); !os.IsNotExist(err) {
			t.Fatalf("restored database kept old %s file: %v", suffix, err)
		}
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, "*.restore-old-*"))
	if len(leftovers) != 0 {
		t.Fatalf("restore left old files behind: %v", leftovers)
	}
	restored, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err := restored.FindMachineByReportedID(ctx, "audit-old-machine"); err != nil {
		t.Fatal("restore did not install the snapshot database")
	}
}

func startAuditFakeSMTP(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				write := func(s string) {
					_, _ = w.WriteString(s)
					_ = w.Flush()
				}
				write("220 localhost ESMTP\r\n")
				inData := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if inData {
						if strings.TrimSpace(line) == "." {
							inData = false
							write("250 OK\r\n")
						}
						continue
					}
					upper := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						write("250 localhost\r\n")
					case strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
						write("250 OK\r\n")
					case upper == "DATA":
						inData = true
						write("354 End data with <CR><LF>.<CR><LF>\r\n")
					case upper == "QUIT":
						write("221 Bye\r\n")
						return
					default:
						write("250 OK\r\n")
					}
				}
			}(conn)
		}
	}()
	host, portText, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	return host, port
}

func TestAuditDailySummaryRetriesAfterFailure(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	for k, v := range map[string]string{
		"summary.enabled":    "1",
		"summary.hour":       "0",
		"summary.recipients": "ops@example.com",
	} {
		if err := a.store.SetSetting(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := dead.Addr().(*net.TCPAddr).Port
	_ = dead.Close()
	a.app.cfg.SMTP = SMTPConfig{Host: "127.0.0.1", Port: deadPort, From: "backup@example.test"}
	if err := a.app.sendDailySummary(ctx, now, false); err == nil {
		t.Fatal("summary send to closed SMTP port succeeded")
	}
	if got, _, _ := a.store.GetSetting(ctx, "summary.last_attempt_date"); got != "" {
		t.Fatalf("failed summary marked attempted: %q", got)
	}
	host, port := startAuditFakeSMTP(t)
	a.app.cfg.SMTP = SMTPConfig{Host: host, Port: port, From: "backup@example.test"}
	if err := a.app.sendDailySummary(ctx, now, false); err != nil {
		t.Fatalf("retry summary send failed: %v", err)
	}
	if got, _, _ := a.store.GetSetting(ctx, "summary.last_attempt_date"); got != "2026-12-28" {
		t.Fatalf("successful summary attempt date = %q", got)
	}
	if got, _, _ := a.store.GetSetting(ctx, "summary.last_sent_date"); got != "2026-12-28" {
		t.Fatalf("successful summary sent date = %q", got)
	}
}

func TestAuditMaintainReleasesLocalLockDuringSlowOutbound(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := a.store.SetSetting(ctx, "console_version.checked_at", nowText(now)); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	releaseNow := func() { once.Do(func() { close(release) }) }
	defer releaseNow()
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	if _, err := a.store.CreateWebhook(ctx, Webhook{
		Name: "Slow audit webhook", Preset: "generic", URL: receiver.URL, Enabled: true, Headers: map[string]string{},
	}, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.store.RaiseAlert(ctx, Alert{Fingerprint: "audit:slow-outbound", Kind: "backup_failed", Severity: "error", Title: "Backup failed", Detail: "boom"}, now); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		a.app.Maintain(ctx, now.Add(time.Second))
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("outbound webhook never started")
	}
	if !a.app.maintMu.TryLock() {
		releaseNow()
		t.Fatal("maintenance lock is still held while outbound network is blocked")
	}
	a.app.maintMu.Unlock()
	releaseNow()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("maintenance did not finish after outbound released")
	}
}

func TestAuditBulkCollectRunsHostsConcurrently(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	const hosts = 4
	started := make(chan struct{}, hosts)
	release := make(chan struct{})
	var once sync.Once
	releaseNow := func() { once.Do(func() { close(release) }) }
	defer releaseNow()
	servers := make([]*httptest.Server, 0, hosts)
	for i := 0; i < hosts; i++ {
		idx := i
		fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/auth/login":
				started <- struct{}{}
				select {
				case <-release:
				case <-time.After(2 * time.Second):
					http.Error(w, "slow", http.StatusGatewayTimeout)
					return
				}
				_, _ = w.Write([]byte(`{"AccessToken":"bulk-token"}`))
			case "/api/v1/systeminfo":
				_, _ = fmt.Fprintf(w, `{"MachineName":"Bulk Audit %d","MachineID":"bulk-audit-%d"}`, idx, idx)
			case "/api/v1/backups":
				_, _ = w.Write([]byte(`[]`))
			default:
				http.NotFound(w, r)
			}
		}))
		servers = append(servers, fake)
		t.Cleanup(fake.Close)
	}
	var hostLines []string
	for _, s := range servers {
		hostLines = append(hostLines, s.URL)
	}
	values := url.Values{
		"csrf":       {a.csrf},
		"bulk_hosts": {strings.Join(hostLines, "\n")},
		"password":   {"bulk-pass"},
		"allow_http": {"1"},
	}
	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := a.client.PostForm(a.url("/settings/collect"), values)
		if err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()
	for i := 0; i < hosts; i++ {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			releaseNow()
			t.Fatalf("only %d of %d bulk hosts started concurrently", i, hosts)
		}
	}
	releaseNow()
	select {
	case err := <-errCh:
		t.Fatal(err)
	case resp := <-respCh:
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Bulk direct import finished") {
			t.Fatalf("bulk concurrent collect = %d %.300s", resp.StatusCode, body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bulk collect request did not finish")
	}
}

func TestAuditIntegrationEventsPageBeyond5000CaseEvents(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	m := seedMachine(t, a.store, t0, "audit-events-machine", "Events Box")
	if err := a.store.SetCasesEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	ingestCaseRun(t, a, m, "DB-1", "Docs", "Fatal", t0.Add(time.Hour))
	cases, _ := a.store.ListCases(ctx, CaseFilter{Status: CaseOpen})
	if len(cases) != 1 {
		t.Fatalf("case missing: %+v", cases)
	}
	caseID := cases[0].ID
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO alert_case_events(case_id, ts, kind, incident, source, source_id, detail) VALUES(?, ?, ?, ?, 'audit', '', 'bulk')`)
	if err != nil {
		t.Fatal(err)
	}
	var newestCase time.Time
	for i := 1; i <= 5005; i++ {
		newestCase = t0.Add(time.Hour + time.Duration(i)*time.Second)
		if _, err := stmt.ExecContext(ctx, caseID, nowText(newestCase), caseRepeated, i+1); err != nil {
			t.Fatal(err)
		}
	}
	_ = stmt.Close()
	alertStmt, err := tx.PrepareContext(ctx, `INSERT INTO alerts(fingerprint, kind, severity, machine_id, backup_id, backup_name, title, detail, status, created_at, updated_at) VALUES(?, 'backup_failed', 'error', ?, 'DB-1', 'Docs', ?, 'bulk', 'open', ?, ?)`)
	if err != nil {
		t.Fatal(err)
	}
	var newestAlert time.Time
	for i := 1; i <= 1005; i++ {
		newestAlert = t0.Add(2*time.Hour + time.Duration(i)*time.Second)
		ts := nowText(newestAlert)
		if _, err := alertStmt.ExecContext(ctx, fmt.Sprintf("audit-bulk-alert-%d", i), m.ID, fmt.Sprintf("Bulk alert %d", i), ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	_ = alertStmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	key := createIntegrationKeyViaUI(t, a, map[string][]string{
		"label": {"Audit events key"}, "expiry_days": {"0"}, "integration_scopes": {"alerts.read"},
	})
	code, page, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/events?since="+url.QueryEscape(newestCase.Format(time.RFC3339))+"&limit=50", key, nil)
	if code != http.StatusOK {
		t.Fatalf("events page = %d %s", code, raw)
	}
	foundCase := false
	if data, ok := page["data"].([]any); ok {
		for _, item := range data {
			ev := item.(map[string]any)
			data, _ := ev["data"].(map[string]any)
			if ev["eventKey"] == "alert.repeated" && data["alertCaseId"] == fmt.Sprintf("alc_%d", caseID) {
				foundCase = true
			}
		}
	}
	if !foundCase {
		t.Fatalf("newest case event was dropped from paginated events: %s", raw)
	}
	code, page, raw = integrationReq(t, a, http.MethodGet, "/integrations/v1/events?since="+url.QueryEscape(newestAlert.Format(time.RFC3339))+"&limit=50", key, nil)
	if code != http.StatusOK {
		t.Fatalf("alert events page = %d %s", code, raw)
	}
	foundAlert := false
	if data, ok := page["data"].([]any); ok {
		for _, item := range data {
			ev := item.(map[string]any)
			if ev["summary"] == "Bulk alert 1005" {
				foundAlert = true
			}
		}
	}
	if !foundAlert {
		t.Fatalf("newest alert was dropped from paginated events: %s", raw)
	}
}

func TestAuditIntegrationMachinesBatchRestoreStatusAndUpdatedSince(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	oldMachine := seedMachine(t, a.store, base, "audit-int-old", "Old Batch Box")
	newMachine := seedMachine(t, a.store, base, "audit-int-new", "New Batch Box")
	rawBody, _ := json.Marshal(completionPayload("audit-int-new", "New Batch Box", "DB-1", "Docs", "Success", base.Add(time.Hour)))
	var payload map[string]any
	_ = json.Unmarshal(rawBody, &payload)
	data := payload["Data"].(map[string]any)
	data["WarningsActualLength"], data["Warnings"] = 0, []string{}
	rawBody, _ = json.Marshal(payload)
	if _, _, err := a.store.IngestCompletion(ctx, newMachine.ID, rawBody, base.Add(time.Hour+time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.CreateRestoreTestPolicy(ctx, RestoreTestPolicy{
		Name: "Batch policy", Enabled: true, IntervalMinutes: 365 * 24 * 60, AlertOverdue: true,
		Machines: []string{newMachine.ID},
	}, base); err != nil {
		t.Fatal(err)
	}
	rt := restoreTestReportBody("audit-int-new", "DB-1", "Docs", "Success", base.Add(2*time.Hour), base.Add(2*time.Hour+time.Minute))
	rtBody, _ := json.Marshal(rt)
	if _, _, err := a.store.IngestCompletion(ctx, newMachine.ID, rtBody, base.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	oldSeen := base.Add(4 * time.Hour)
	newSeen := base.Add(5 * time.Hour)
	if _, err := a.store.db.Exec(`UPDATE machines SET last_seen_at = ? WHERE id = ?`, nowText(oldSeen), oldMachine.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.db.Exec(`UPDATE machines SET last_seen_at = ? WHERE id = ?`, nowText(newSeen), newMachine.ID); err != nil {
		t.Fatal(err)
	}
	key := createIntegrationKeyViaUI(t, a, map[string][]string{
		"label": {"Batch machines key"}, "expiry_days": {"0"}, "integration_scopes": {"machines.read"},
	})
	code, page, raw := integrationReq(t, a, http.MethodGet, "/integrations/v1/machines?updatedSince="+url.QueryEscape(base.Add(4*time.Hour+30*time.Minute).Format(time.RFC3339)), key, nil)
	if code != http.StatusOK {
		t.Fatalf("batch machines = %d %s", code, raw)
	}
	dataList, _ := page["data"].([]any)
	if len(dataList) != 1 {
		t.Fatalf("updatedSince should return only newer machine: %s", raw)
	}
	machine := dataList[0].(map[string]any)
	if machine["name"] != "New Batch Box" {
		t.Fatalf("wrong machine returned: %s", raw)
	}
	backups, _ := machine["backups"].([]any)
	if len(backups) != 1 {
		t.Fatalf("batch backups = %s", raw)
	}
	restoreTest, _ := backups[0].(map[string]any)["restoreTest"].(map[string]any)
	if restoreTest == nil || restoreTest["lastTestStatus"] != "Passed" || restoreTest["overdue"] != false {
		t.Fatalf("batch restore status = %s", raw)
	}
}

func TestAuditNtfyCriticalUsesHighPriority(t *testing.T) {
	var gotPriority, gotTags string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPriority = r.Header.Get("Priority")
		gotTags = r.Header.Get("Tags")
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	var srv Server
	err := srv.sendNtfy(context.Background(), NotificationSettings{NtfyServer: receiver.URL, NtfyTopic: "alerts"}, notificationPayload{
		Severity: "critical", Title: "Fatal backup failure", Detail: "boom",
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotPriority != "high" || gotTags != "rotating_light" {
		t.Fatalf("critical ntfy priority=%q tags=%q", gotPriority, gotTags)
	}
}

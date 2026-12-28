package console

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"dupliconsole/internal/wsproto"
)

type testApp struct {
	t       *testing.T
	app     *Server
	store   *Store
	ts      *httptest.Server
	origin  string
	baseURL string
	client  *http.Client
	csrf    string
}

func newTestApp(t *testing.T, baseSuffix string) *testApp {
	t.Helper()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// NewUnstartedServer exposes its URL before the handler starts, so the
	// canonical BASE_URL can include the real test port.
	ts := httptest.NewUnstartedServer(nil)
	origin := "http://" + ts.Listener.Addr().String()
	cfg := Config{Addr: "127.0.0.1:0", BaseURL: origin + baseSuffix, TrustedProxies: mustProxies(t, "127.0.0.0/8")}
	app, err := NewServer(context.Background(), cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = app
	ts.Start()
	jar, _ := cookiejar.New(nil)
	a := &testApp{t: t, app: app, store: store, ts: ts, origin: origin, baseURL: cfg.BaseURL, client: &http.Client{Jar: jar, Timeout: 10 * time.Second}}
	t.Cleanup(func() {
		app.Close()
		ts.Close()
		_ = store.Close()
	})
	return a
}

func (a *testApp) url(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return a.baseURL + path
}

func (a *testApp) setupAdmin() {
	a.t.Helper()
	setupURL, token := a.app.SetupURL()
	if setupURL == "" {
		a.t.Fatal("no setup URL")
	}
	resp, err := a.client.PostForm(setupURL, map[string][]string{
		"token": {token}, "password": {"correct horse battery"}, "confirm": {"correct horse battery"},
	})
	if err != nil {
		a.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Overview") {
		a.t.Fatalf("setup failed: status %d body %.300s", resp.StatusCode, body)
	}
	a.refreshCSRF()
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (a *testApp) refreshCSRF() {
	a.t.Helper()
	resp, body := a.get("/settings")
	if resp.StatusCode != http.StatusOK {
		a.t.Fatalf("GET /settings = %d", resp.StatusCode)
	}
	m := csrfPattern.FindSubmatch(body)
	if m == nil {
		a.t.Fatal("no CSRF token in settings page")
	}
	a.csrf = string(m[1])
}

func (a *testApp) get(path string) (*http.Response, []byte) {
	a.t.Helper()
	resp, err := a.client.Get(a.url(path))
	if err != nil {
		a.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, body
}

func (a *testApp) postForm(path string, values map[string][]string, withCSRF bool) (*http.Response, []byte) {
	a.t.Helper()
	form := map[string][]string{}
	for k, v := range values {
		form[k] = v
	}
	if withCSRF {
		form["csrf"] = []string{a.csrf}
	}
	resp, err := a.client.PostForm(a.url(path), form)
	if err != nil {
		a.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, body
}

func (a *testApp) postJSONURL(fullURL string, v any) (*http.Response, []byte) {
	a.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		a.t.Fatal(err)
	}
	resp, err := http.Post(fullURL, "application/json", bytes.NewReader(b))
	if err != nil {
		a.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, body
}

type claimedResponse struct {
	Success            bool                    `json:"success"`
	StatusMessage      string                  `json:"statusMessage"`
	JWT                string                  `json:"jwt"`
	ServerURL          string                  `json:"serverUrl"`
	CertificateURL     string                  `json:"certificateUrl"`
	ServerCertificates []MiniServerCertificate `json:"serverCertificates"`
	ClaimLink          string                  `json:"claimLink"`
	StatusLink         string                  `json:"statusLink"`
}

func (a *testApp) register(v map[string]any) (*http.Response, claimedResponse) {
	a.t.Helper()
	resp, body := a.postJSONURL(a.url("/remotecontrol/register"), v)
	var out claimedResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			a.t.Fatalf("decode register response: %v body=%s", err, body)
		}
	}
	return resp, out
}

func registerBody(machineID, name string) map[string]any {
	return map[string]any{
		"instanceId": "instance-" + machineID, "machineId": machineID, "machineName": name,
		"installId": "install-" + machineID, "localTime": "2026-12-27T12:00:00Z", "version": "2.4.1.2",
		"packageTypeId": "Docker", "operatingSystem": "Linux", "reducedreporting": "true",
	}
}

func (a *testApp) apiJSON(path string) (int, map[string]any) {
	a.t.Helper()
	resp, body := a.get(path)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func findMachine(t *testing.T, api map[string]any, name string) map[string]any {
	t.Helper()
	list, _ := api["machines"].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if m["machineName"] == name {
			return m
		}
	}
	t.Fatalf("machine %q not found in API response", name)
	return nil
}

// --- test WebSocket client ---

func parsePublicKey(t *testing.T, pemText string) *rsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		t.Fatal("not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		t.Fatal("not RSA")
	}
	return key
}

func publicKeyPEM(t *testing.T, key *rsa.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type wsClient struct {
	t      *testing.T
	ws     *websocket.Conn
	priv   *rsa.PrivateKey
	server *rsa.PublicKey
	id     string
}

func (a *testApp) dial(t *testing.T, serverURL string) *wsClient {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial(serverURL, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", serverURL, err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c := &wsClient{t: t, ws: ws, priv: priv, id: "test-client-" + newRandomID(4)}
	t.Cleanup(func() { _ = ws.Close() })
	return c
}

func (c *wsClient) readWelcome() (wsproto.Envelope, wsproto.Welcome) {
	c.t.Helper()
	_ = c.ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	mt, raw, err := c.ws.ReadMessage()
	if err != nil || mt != websocket.TextMessage {
		c.t.Fatalf("read welcome: mt=%d err=%v", mt, err)
	}
	env, err := wsproto.ParseEnvelope(raw)
	if err != nil {
		c.t.Fatal(err)
	}
	if env.Type != wsproto.TypeWelcome {
		c.t.Fatalf("expected welcome, got %q", env.Type)
	}
	var welcome wsproto.Welcome
	if err := env.PayloadJSON(&welcome); err != nil {
		c.t.Fatal(err)
	}
	return env, welcome
}

func (c *wsClient) send(env wsproto.Envelope) {
	c.t.Helper()
	compact, err := wsproto.EncryptTransport(env, c.server)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := c.ws.WriteMessage(websocket.TextMessage, []byte(compact)); err != nil {
		c.t.Fatalf("write ws: %v", err)
	}
}

func (c *wsClient) readEncrypted() (wsproto.Envelope, error) {
	_ = c.ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	mt, raw, err := c.ws.ReadMessage()
	if err != nil {
		return wsproto.Envelope{}, err
	}
	if mt != websocket.TextMessage {
		return wsproto.Envelope{}, fmt.Errorf("message type %d", mt)
	}
	return wsproto.DecryptTransport(string(raw), c.priv)
}

func (c *wsClient) mustRead() wsproto.Envelope {
	c.t.Helper()
	env, err := c.readEncrypted()
	if err != nil {
		c.t.Fatalf("read encrypted: %v", err)
	}
	return env
}

func (a *testApp) connectAgent(t *testing.T, claim claimedResponse) (*wsClient, string, wsproto.ControlRequest) {
	t.Helper()
	c := a.dial(t, claim.ServerURL)
	welcomeEnv, welcome := c.readWelcome()
	if welcomeEnv.MessageID == "" || welcomeEnv.From != "server" {
		t.Fatalf("bad welcome envelope: %+v", welcomeEnv)
	}
	hasV2 := false
	for _, v := range welcome.SupportedProtocolVersions {
		if v == wsproto.ProtocolVersion {
			hasV2 = true
		}
	}
	if !hasV2 {
		t.Fatalf("welcome does not offer protocol 2: %+v", welcome)
	}
	var cert *MiniServerCertificate
	for i := range claim.ServerCertificates {
		if claim.ServerCertificates[i].PublicKeyHash == welcome.PublicKeyHash {
			cert = &claim.ServerCertificates[i]
		}
	}
	if cert == nil {
		t.Fatalf("welcome key hash %q does not match claimed certificates", welcome.PublicKeyHash)
	}
	c.server = parsePublicKey(t, cert.PublicKey)

	auth, err := wsproto.NewEnvelope(c.id, "server", wsproto.TypeAuth, welcomeEnv.MessageID, wsproto.AuthMessage{
		Token: claim.JWT, PublicKey: publicKeyPEM(t, &c.priv.PublicKey), ClientVersion: "test-client",
		ProtocolVersion: wsproto.ProtocolVersion,
		Metadata:        map[string]string{"machine-name": "E2E Box", "machine-id": "machine-e2e", "client-version": "test-client"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.send(auth)

	authEnv := c.mustRead()
	if authEnv.Type != wsproto.TypeAuth || authEnv.MessageID != welcomeEnv.MessageID {
		t.Fatalf("expected auth result for welcome id, got %+v", authEnv)
	}
	var result wsproto.AuthResultMessage
	if err := authEnv.PayloadJSON(&result); err != nil || !result.Accepted || result.WillReplaceToken {
		t.Fatalf("auth not accepted: %+v err=%v", result, err)
	}

	controlEnv := c.mustRead()
	if controlEnv.Type != wsproto.TypeControl || controlEnv.MessageID == "" {
		t.Fatalf("expected control message, got %+v", controlEnv)
	}
	var control wsproto.ControlRequest
	if err := controlEnv.PayloadJSON(&control); err != nil {
		t.Fatal(err)
	}
	if control.Command != wsproto.CommandUpdateSettings {
		t.Fatalf("expected updatesettings, got %q", control.Command)
	}
	return c, controlEnv.MessageID, control
}

func (c *wsClient) ackSettings(messageID string, control wsproto.ControlRequest, success bool, errMsg string) {
	c.t.Helper()
	var errPtr *string
	if errMsg != "" {
		errPtr = &errMsg
	}
	env, err := wsproto.NewEnvelope(c.id, "server", wsproto.TypeControl, messageID, wsproto.ControlResponse{
		Success: success, Output: map[string]string{"settingsversion": control.Parameters["settingsversion"]}, ErrorMessage: errPtr,
	})
	if err != nil {
		c.t.Fatal(err)
	}
	c.send(env)
}

func (c *wsClient) ping(id string) {
	c.t.Helper()
	env, _ := wsproto.NewEnvelope(c.id, "server", wsproto.TypePing, id, nil)
	c.send(env)
	deadline := time.Now().Add(3 * time.Second)
	for {
		pong, err := c.readEncrypted()
		if err != nil {
			c.t.Fatalf("waiting for pong: %v", err)
		}
		if pong.Type == wsproto.TypePong {
			if pong.MessageID != id {
				c.t.Fatalf("pong messageId = %q, want %q", pong.MessageID, id)
			}
			return
		}
		if time.Now().After(deadline) {
			c.t.Fatal("pong not received")
		}
	}
}

// --- tests ---

func TestQueryEnrollmentTokenAndRegistrationRateLimit(t *testing.T) {
	a := newTestApp(t, "")
	now := time.Now().UTC()
	token := "dt1_query_token_example"
	if _, err := a.store.CreateEnrollmentToken(context.Background(), "query", sha256Hex(token), tokenPrefix(token), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// A client that posts the documented URL without copying its query into
	// the body still auto-enrolls.
	resp, claim := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody("query-machine", "Query Box"))
	if resp.StatusCode != http.StatusOK || claim.JWT == "" {
		t.Fatalf("query token enrollment: %d %+v", resp.StatusCode, claim)
	}
	// An invalid query token is rejected, never silently made pending.
	resp, _ = a.registerURLWithQuery("/remotecontrol/register?enrollment_token=dt1_invalid", registerBody("query-bad", "Query Bad"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid query token returned %d, want 401", resp.StatusCode)
	}
	// Registration is limited per client address (30 per 10 minutes); the two
	// calls above already used two slots.
	for i := 0; i < 28; i++ {
		resp, _ := a.register(registerBody("rate-machine", fmt.Sprintf("Rate %d", i)))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("registration %d inside the limit returned %d", i+3, resp.StatusCode)
		}
	}
	resp, _ = a.register(registerBody("rate-machine", "Rate over limit"))
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("registration over the limit returned %d Retry-After=%q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

func (a *testApp) registerURLWithQuery(pathAndQuery string, v map[string]any) (*http.Response, claimedResponse) {
	a.t.Helper()
	resp, body := a.postJSONURL(a.url(pathAndQuery), v)
	var out claimedResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			a.t.Fatalf("decode register response: %v body=%s", err, body)
		}
	}
	return resp, out
}

func TestEndToEndEnrollmentWebSocketIngestionAndRevocation(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()

	// 1. Default enrollment: pending, admin approval, claim poll.
	resp, pending := a.register(registerBody("machine-pending", "Lab Box"))
	if resp.StatusCode != http.StatusOK || pending.ClaimLink == "" || pending.StatusLink == "" {
		t.Fatalf("pending register: status=%d resp=%+v", resp.StatusCode, pending)
	}
	resp, body := a.postJSONURL(pending.StatusLink, map[string]any{"machineId": "machine-pending"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"success":false`) {
		t.Fatalf("pending status poll: %d %s", resp.StatusCode, body)
	}
	resp, page := a.get("/machines")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Lab Box") || !strings.Contains(string(page), "Waiting for approval") {
		t.Fatalf("pending machine missing from machines page: %d", resp.StatusCode)
	}
	re := regexp.MustCompile(`/enrollments/([a-f0-9]+)/approve`)
	m := re.FindSubmatch(page)
	if m == nil {
		t.Fatal("no approval form on machines page")
	}
	resp, body = a.postForm("/enrollments/"+string(m[1])+"/approve", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Machine approved") {
		t.Fatalf("approve: %d %.300s", resp.StatusCode, body)
	}
	resp, body = a.postJSONURL(pending.StatusLink, map[string]any{"machineId": "machine-pending"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approved status poll: %d %s", resp.StatusCode, body)
	}
	var claimedPending claimedResponse
	if err := json.Unmarshal(body, &claimedPending); err != nil || !claimedPending.Success || claimedPending.JWT == "" || claimedPending.ServerURL == "" || len(claimedPending.ServerCertificates) == 0 {
		t.Fatalf("approved claim response invalid: %s err=%v", body, err)
	}

	// 2. Single-use enrollment token auto-enrolls. The response contains the
	// one-time registration URL; the token itself is never stored in clear.
	a.refreshCSRF()
	resp, body = a.postForm("/settings/enrollment-tokens", map[string][]string{"label": {"E2E token"}, "expiry_hours": {"24"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Enrollment URL ready") {
		t.Fatalf("create token: %d %.400s", resp.StatusCode, body)
	}
	regURL := regexp.MustCompile(`value="([^"]*enrollment_token=[^"]+)"`).FindSubmatch(body)
	if regURL == nil {
		t.Fatal("enrollment URL not shown in one-time reveal")
	}
	token := regexp.MustCompile(`enrollment_token=([^&"]+)`).FindSubmatch(regURL[1])
	if token == nil {
		t.Fatal("no token in enrollment URL")
	}
	// Reloading Settings must not reveal the token again.
	_, reloaded := a.get("/settings")
	if bytes.Contains(reloaded, token[1]) {
		t.Fatal("enrollment token was shown a second time")
	}

	e2eBody := registerBody("machine-e2e", "E2E Box")
	e2eBody["enrollment_token"] = string(token[1])
	resp, claim := a.register(e2eBody)
	if resp.StatusCode != http.StatusOK || claim.JWT == "" || claim.ServerURL == "" || len(claim.ServerCertificates) == 0 {
		t.Fatalf("token enroll: status=%d resp=%+v", resp.StatusCode, claim)
	}
	if !strings.HasPrefix(claim.CertificateURL, a.app.cfg.BaseURL) || !strings.HasPrefix(claim.ServerURL, "ws://") {
		t.Fatalf("claim URLs not derived from BASE_URL: %+v", claim)
	}
	resp, replay := a.register(e2eBody)
	if resp.StatusCode != http.StatusOK || replay.JWT != claim.JWT {
		t.Fatalf("lost-response replay did not return the same credentials: %d %+v", resp.StatusCode, replay)
	}
	otherBody := registerBody("machine-other", "Intruder")
	otherBody["enrollment_token"] = string(token[1])
	if resp, _ := a.register(otherBody); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused token for another machine: status %d", resp.StatusCode)
	}
	if resp, _ := a.register(func() map[string]any {
		b := registerBody("machine-bad-token", "Nope")
		b["enrollment_token"] = "dt1_not-a-real-token"
		return b
	}()); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token was not rejected: status %d", resp.StatusCode)
	}

	// 3. WebSocket protocol: welcome, auth, updatesettings, ack, ping/pong.
	ws, controlID, control := a.connectAgent(t, claim)
	reportURL := control.Parameters["reportingurl"]
	activityURL := control.Parameters["activityurl"]
	version := control.Parameters["settingsversion"]
	if reportURL == "" || activityURL == "" || version == "" || !strings.Contains(control.Parameters["reportoperations"], "Backup") || !strings.Contains(control.Parameters["reportoperations"], "RestoreTest") {
		t.Fatalf("incomplete updatesettings parameters: %+v", control.Parameters)
	}
	if !strings.HasPrefix(reportURL, a.app.cfg.BaseURL+"/remotecontrol/report/") {
		t.Fatalf("reportingurl not absolute on BASE_URL: %q", reportURL)
	}
	ws.ackSettings(controlID, control, true, "")
	ws.ping("ping-1")

	status, machinesAPI := a.apiJSON("/api/v1/machines")
	if status != http.StatusOK {
		t.Fatalf("machines API: %d", status)
	}
	machine := findMachine(t, machinesAPI, "E2E Box")
	machineID := machine["id"].(string)
	if machine["connected"] != true || machine["status"] != "active" {
		t.Fatalf("machine not active/connected: %+v", machine)
	}
	settings, _ := machine["settings"].(map[string]any)
	if settings["ackedVersion"] == nil || settings["error"] != nil && settings["error"] != "" {
		t.Fatalf("settings ack not recorded: %+v", settings)
	}

	// 4. Status ingestion through the callback URLs from the control message.
	start := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
	now := time.Now().UTC()
	meta := map[string]any{
		"duplicatiVersion": "2.4.1.2", "machineId": "machine-e2e", "backupId": "DB-42",
		"backupName": "Home", "machineName": "E2E Box", "destinationType": "file",
	}
	activity := func(status string, at time.Time, progress map[string]any, errMsg string) map[string]any {
		return map[string]any{
			"operation": "Backup", "status": status, "startedUtc": start.Format(time.RFC3339Nano), "reportedUtc": at.Format(time.RFC3339Nano),
			"isCompleted": status == "Completed" || status == "Failed", "errorMessage": errMsg, "backendEvents": 4, "logEntries": 9,
			"progress": progress, "recentLogLines": []string{"[Info] Backup started", "[Info] Scanning files"}, "metadata": meta,
		}
	}
	for _, tc := range []struct {
		status   string
		progress map[string]any
	}{
		{"Started", nil},
		{"Progress", map[string]any{"phase": "Backup_ProcessingFiles", "progress": 0.4, "filesProcessed": 4, "fileSizeProcessed": 4096, "fileCount": 10, "fileSize": 10240, "activeTransfers": 1}},
	} {
		resp, body := a.postJSONURL(activityURL, activity(tc.status, now, tc.progress, ""))
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("activity %s: %d %s", tc.status, resp.StatusCode, body)
		}
	}
	completed := activity("Completed", now.Add(time.Second), map[string]any{"phase": "Complete", "progress": 1}, "")
	if resp, body := a.postJSONURL(activityURL, completed); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("activity Completed: %d %s", resp.StatusCode, body)
	}
	completion := map[string]any{
		"Data": map[string]any{
			"MainOperation": "Backup", "ParsedResult": "Success", "BeginTime": start.Format(time.RFC3339Nano),
			"EndTime": now.Add(2 * time.Second).Format(time.RFC3339Nano), "Duration": "00:02:02",
		},
		"Extra":     map[string]any{"OperationName": "Backup", "backup-id": "DB-42", "backup-name": "Home", "machine-id": "machine-e2e"},
		"LogLines":  []string{"[Info] Backup started", "[Info] Backup completed successfully"},
		"Exception": nil,
	}
	for i := 0; i < 2; i++ { // duplicate delivery must be idempotent
		resp, body := a.postJSONURL(reportURL, completion)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("completion delivery %d: %d %s", i, resp.StatusCode, body)
		}
	}
	broken := strings.TrimSuffix(activityURL, activityURL[strings.LastIndex(activityURL, "/"):]) + "/wrong-secret"
	if resp, _ := a.postJSONURL(broken, completed); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong callback secret returned %d, want 404", resp.StatusCode)
	}

	status, jobsAPI := a.apiJSON("/api/v1/jobs?machine=" + machineID)
	if status != http.StatusOK {
		t.Fatalf("jobs API: %d", status)
	}
	jobs, _ := jobsAPI["jobs"].([]any)
	if len(jobs) != 1 {
		t.Fatalf("expected exactly one deduplicated job, got %d", len(jobs))
	}
	job := jobs[0].(map[string]any)
	jobID := job["id"].(string)
	if job["backupId"] != "DB-42" || job["backupName"] != "Home" || job["status"] != "success" || job["result"] != "Success" {
		t.Fatalf("unexpected job from ingestion: %+v", job)
	}

	// 5. Every UI page renders with live data; partial responses are fragments.
	for _, path := range []string{"/", "/machines", "/machines/" + machineID, "/jobs", "/jobs/" + jobID, "/events", "/events?level=info&category=job", "/settings"} {
		resp, body := a.get(path)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d", path, resp.StatusCode)
			continue
		}
		text := string(body)
		if !strings.Contains(text, "<!doctype html>") || strings.Contains(text, "internal error") {
			t.Errorf("GET %s did not render the full page", path)
		}
		if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s missing security headers", path)
		}
	}
	_, jobPage := a.get("/jobs/" + jobID)
	for _, want := range []string{"Home", "Backup completed successfully", "DB-42", "E2E Box", "Operation log"} {
		if !strings.Contains(string(jobPage), want) {
			t.Errorf("job detail missing %q", want)
		}
	}
	_, partialResp := a.get("/jobs/" + jobID + "?partial=1")
	if strings.Contains(string(partialResp), "<!doctype html>") || !strings.Contains(string(partialResp), `id="live-region"`) {
		t.Fatal("partial=1 did not return the live fragment")
	}
	_, dash := a.get("/")
	if !strings.Contains(string(dash), "E2E Box") || !strings.Contains(string(dash), "Home") {
		t.Fatal("dashboard does not show live machine and run data")
	}
	_, eventsPage := a.get("/events?level=info")
	if !strings.Contains(string(eventsPage), "Settings acknowledged by E2E Box") || !strings.Contains(string(eventsPage), "Backup completed: Home") {
		t.Fatal("events page missing expected events")
	}

	// 6. CSRF, unauthenticated access, and next-redirect hardening.
	if resp, _ := a.postForm("/settings/enrollment-tokens", map[string][]string{"label": {"no csrf"}, "expiry_hours": {"24"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF returned %d, want 403", resp.StatusCode)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 5 * time.Second}
	resp, _ = noRedirect.Get(a.url("/api/v1/overview"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API returned %d", resp.StatusCode)
	}
	resp, _ = noRedirect.Get(a.url("/"))
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "/login?next=") {
		t.Fatalf("unauthenticated UI returned %d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	loginForm := map[string][]string{"password": {"correct horse battery"}, "next": {"//evil.example/phish"}}
	resp, _ = noRedirect.PostForm(a.url("/login"), loginForm)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != a.app.cfg.BaseURL+"/" {
		t.Fatalf("unsafe next redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	badLogin, _ := noRedirect.PostForm(a.url("/login"), map[string][]string{"password": {"wrong"}})
	if badLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password returned %d", badLogin.StatusCode)
	}

	// 7. Revocation closes the socket immediately and invalidates token and callback URLs.
	resp, body = a.postForm("/machines/"+machineID+"/revoke", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Machine revoked") {
		t.Fatalf("revoke: %d %.300s", resp.StatusCode, body)
	}
	_ = ws.ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := ws.ws.ReadMessage(); err == nil {
		t.Fatal("revoked machine's WebSocket stayed open")
	}
	if resp, _ := a.postJSONURL(activityURL, completed); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("callback after revoke returned %d, want 404", resp.StatusCode)
	}
	_, machinesAfter := a.apiJSON("/api/v1/machines")
	revoked := findMachine(t, machinesAfter, "E2E Box")
	if revoked["status"] != "revoked" || revoked["connected"] != false {
		t.Fatalf("machine not revoked/disconnected: %+v", revoked)
	}

	// The old JWT got a welcome (that is plaintext) but must fail authentication.
	old := a.dial(t, claim.ServerURL)
	welcomeEnv, _ := old.readWelcome()
	var cert *MiniServerCertificate
	for i := range claim.ServerCertificates {
		if claim.ServerCertificates[i].PublicKeyHash == "" {
			continue
		}
		cert = &claim.ServerCertificates[i]
	}
	old.server = parsePublicKey(t, cert.PublicKey)
	authEnv, _ := wsproto.NewEnvelope(old.id, "server", wsproto.TypeAuth, welcomeEnv.MessageID, wsproto.AuthMessage{
		Token: claim.JWT, PublicKey: publicKeyPEM(t, &old.priv.PublicKey), ClientVersion: "test", ProtocolVersion: 2,
	})
	old.send(authEnv)
	_ = old.ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := old.ws.ReadMessage(); err == nil {
		t.Fatal("revoked token authenticated")
	}
}

func TestPathPrefixAndForwardedHeadersOnRegistration(t *testing.T) {
	// BASE_URL with a path prefix: links include the prefix, and both the
	// preserved-prefix and proxy-stripped routes reach the same handler.
	a := newTestApp(t, "/console")
	resp, pending := a.register(registerBody("prefixed-machine", "Prefixed Box"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register with prefix: %d", resp.StatusCode)
	}
	if !strings.HasPrefix(pending.ClaimLink, a.origin+"/console/claim/") || !strings.HasPrefix(pending.StatusLink, a.origin+"/console/remotecontrol/claim/") {
		t.Fatalf("claim links missing base prefix: %+v", pending)
	}
	// Proxy strips the prefix before forwarding to the app.
	stripped := a.origin + "/remotecontrol/register"
	resp2, body := a.postJSONURL(stripped, registerBody("stripped-machine", "Stripped Box"))
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("stripped route failed: %d %s", resp2.StatusCode, body)
	}
	var second claimedResponse
	_ = json.Unmarshal(body, &second)
	if !strings.HasPrefix(second.ClaimLink, a.origin+"/console/claim/") {
		t.Fatalf("stripped route generated link without public prefix: %q", second.ClaimLink)
	}
	for _, path := range []string{"/console/static/app.css", "/static/app.css", "/console/healthz", "/healthz"} {
		resp, err := http.Get(a.origin + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d", path, resp.StatusCode)
		}
	}

	// No BASE_URL: trusted forwarded headers supply scheme, host and prefix for
	// generated registration links; an untrusted caller cannot.
	store, _ := OpenStore(t.TempDir())
	t.Cleanup(func() { _ = store.Close() })
	app, err := NewServer(context.Background(), Config{Addr: "127.0.0.1:0", TrustedProxies: mustProxies(t, "127.0.0.0/8")}, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	bodyJSON, _ := json.Marshal(registerBody("forwarded-machine", "Forwarded Box"))
	req := httptest.NewRequest("POST", "http://internal:8200/remotecontrol/register", bytes.NewReader(bodyJSON))
	req.RemoteAddr = "127.0.0.1:4321"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Forwarded", "for=203.0.113.5;proto=https;host=console.example.test")
	req.Header.Set("X-Forwarded-Prefix", "/backups")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("forwarded registration: %d %s", rec.Code, rec.Body.String())
	}
	var fwd claimedResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &fwd)
	if !strings.HasPrefix(fwd.ClaimLink, "https://console.example.test/backups/claim/") || !strings.HasPrefix(fwd.StatusLink, "https://console.example.test/backups/remotecontrol/claim/") {
		t.Fatalf("forwarded headers not reflected in links: %+v", fwd)
	}
	// The generated prefixed status link must route when the proxy preserves
	// the prefix and announces it through X-Forwarded-Prefix.
	statusReq := httptest.NewRequest("POST", fwd.StatusLink, bytes.NewReader(bodyJSON))
	statusReq.RemoteAddr = "127.0.0.1:4321"
	statusReq.Header.Set("Content-Type", "application/json")
	statusReq.Header.Set("Forwarded", "for=203.0.113.5;proto=https;host=console.example.test")
	statusReq.Header.Set("X-Forwarded-Prefix", "/backups")
	recStatus := httptest.NewRecorder()
	app.ServeHTTP(recStatus, statusReq)
	if recStatus.Code != http.StatusOK || !strings.Contains(recStatus.Body.String(), `"success":false`) {
		t.Fatalf("prefixed status link did not route: %d %s", recStatus.Code, recStatus.Body.String())
	}
	assetReq := httptest.NewRequest("GET", "http://internal:8200/backups/static/app.css", nil)
	assetReq.RemoteAddr = "127.0.0.1:4321"
	assetReq.Header.Set("X-Forwarded-Prefix", "/backups")
	recAsset := httptest.NewRecorder()
	app.ServeHTTP(recAsset, assetReq)
	if recAsset.Code != http.StatusOK || !strings.Contains(recAsset.Body.String(), "--base-1") {
		t.Fatalf("prefixed static asset did not route: %d", recAsset.Code)
	}
	req2 := httptest.NewRequest("POST", "http://internal:8200/remotecontrol/register", bytes.NewReader(bodyJSON))
	req2.RemoteAddr = "203.0.113.50:9999"
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Forwarded", "proto=https;host=evil.example")
	req2.Header.Set("X-Forwarded-Prefix", "/evil")
	rec2 := httptest.NewRecorder()
	app.ServeHTTP(rec2, req2)
	var untrusted claimedResponse
	_ = json.Unmarshal(rec2.Body.Bytes(), &untrusted)
	if !strings.HasPrefix(untrusted.ClaimLink, "http://internal:8200/claim/") {
		t.Fatalf("untrusted forwarding headers changed public links: %+v", untrusted)
	}
}

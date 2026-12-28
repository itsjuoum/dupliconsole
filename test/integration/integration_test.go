//go:build integration

// Package integration_test drives the real Docker stack: DupliConsole behind a
// TLS reverse proxy, the stock Duplicati 2.4.1.2 agent, a real backup, report
// ingestion, and a full restart. Run it with:
//
//	DUPLI_INTEGRATION=1 go test -tags integration -v ./test/integration -timeout 15m
package integration_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	consoleBase      = "https://proxy"
	agentAPIBase     = "http://127.0.0.1:18210"
	adminPassword    = "integration-admin-pass"
	agentAPIPassword = "integration-pass"
)

type stack struct {
	t       *testing.T
	dir     string
	compose string
	client  *http.Client
	agent   *http.Client
}

func TestDockerStockAgentEnrollmentBackupAndRestart(t *testing.T) {
	if os.Getenv("DUPLI_INTEGRATION") == "" {
		t.Skip("set DUPLI_INTEGRATION=1 to run the Docker integration test")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	s := &stack{t: t, dir: dir, compose: filepath.Join(dir, "compose.yml")}
	s.runCompose(nil, "down", "-v", "--remove-orphans") // best effort: start from clean volumes
	t.Cleanup(func() {
		if t.Failed() {
			s.dumpLogs()
		}
		s.runCompose(nil, "down", "-v", "--remove-orphans")
	})

	certDir := filepath.Join(dir, "certs")
	caPath := generateCerts(t, certDir)
	s.client = consoleClient(t, caPath)
	s.agent = &http.Client{Timeout: 15 * time.Second}

	s.runCompose(nil, "up", "-d", "--build", "console", "proxy")
	s.waitFor(120*time.Second, "Console TLS health check", func() (bool, error) {
		resp, err := s.client.Get(consoleBase + "/healthz")
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK, nil
	})

	logs := s.runCompose(nil, "logs", "--no-log-prefix", "console")
	m := regexp.MustCompile(`setup_url="([^"]+)"`).FindStringSubmatch(logs)
	if m == nil {
		t.Fatalf("first-run setup URL not found in console logs:\n%s", logs)
	}
	setupURL, err := url.Parse(m[1])
	if err != nil {
		t.Fatal(err)
	}
	setupToken := setupURL.Query().Get("token")

	// First-run setup through the public TLS URL.
	resp, err := s.client.PostForm(consoleBase+"/setup", url.Values{
		"token": {setupToken}, "password": {adminPassword}, "confirm": {adminPassword},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Overview") {
		t.Fatalf("setup failed: status %d body %s", resp.StatusCode, body)
	}
	csrf := s.csrf()

	// Create a single-use token, which is revealed once on the redirected page.
	resp, err = s.client.PostForm(consoleBase+"/settings/enrollment-tokens", url.Values{
		"csrf": {csrf}, "label": {"Docker stack agent"}, "expiry_hours": {"24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body = readAll(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Enrollment URL ready") {
		t.Fatalf("token creation failed: status %d body %s", resp.StatusCode, body)
	}
	em := regexp.MustCompile(`enrollment_token=([A-Za-z0-9_\-]+)`).FindStringSubmatch(body)
	if em == nil {
		t.Fatal("enrollment token missing from one-time reveal page")
	}
	enrollToken := em[1]
	resp, err = s.client.Get(consoleBase + "/settings")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readAll(resp), enrollToken) {
		t.Fatal("enrollment token was revealed a second time")
	}

	// Start the stock Duplicati agent against the TLS proxy.
	s.runCompose([]string{"ENROLL_TOKEN=" + enrollToken}, "up", "-d", "--build", "agent")

	var agentToken string
	s.waitFor(120*time.Second, "agent local API login", func() (bool, error) {
		tok, err := agentLogin(s.agent)
		if err != nil {
			return false, err
		}
		agentToken = tok
		return true, nil
	})

	var machineID string
	s.waitFor(90*time.Second, "agent enrollment, WebSocket auth and settings acknowledgement", func() (bool, error) {
		api, err := s.machinesAPI()
		if err != nil {
			return false, err
		}
		if len(api.Pending) != 0 {
			return false, fmt.Errorf("unexpected pending enrollments: %d", len(api.Pending))
		}
		if len(api.Machines) != 1 {
			return false, fmt.Errorf("expected 1 machine, got %d", len(api.Machines))
		}
		mach := api.Machines[0]
		if mach.Status != "active" || !mach.Connected || mach.Settings.AckedVersion == nil {
			return false, fmt.Errorf("machine state: status=%s connected=%v acked=%v", mach.Status, mach.Connected, mach.Settings.AckedVersion != nil)
		}
		machineID = mach.ID
		return true, nil
	})
	t.Logf("stock agent connected: machine=%s", machineID)

	backupNum, err := agentCreateBackup(s.agent, agentToken)
	if err != nil {
		t.Fatalf("create backup on agent: %v", err)
	}
	if err := agentStartBackup(s.agent, agentToken, backupNum); err != nil {
		t.Fatalf("start backup on agent: %v", err)
	}

	var job jobDTO
	s.waitFor(120*time.Second, "backup activity and completion reports to reach the console", func() (bool, error) {
		jobs, err := s.jobsAPI(machineID)
		if err != nil {
			return false, err
		}
		for _, j := range jobs {
			if j.BackupName == "Integration Backup" && j.Status == "success" && j.Result == "Success" && j.EndedAt != nil {
				job = j
				return true, nil
			}
		}
		if len(jobs) > 0 {
			return false, fmt.Errorf("latest job status=%s result=%s ended=%v", jobs[0].Status, jobs[0].Result, jobs[0].EndedAt != nil)
		}
		return false, fmt.Errorf("no jobs reported yet")
	})
	t.Logf("real backup ingested: job=%s backupId=%s", job.ID, job.BackupID)
	if job.BackupID != "DB-"+backupNum {
		t.Errorf("reported backup id = %q, want DB-%s", job.BackupID, backupNum)
	}
	if job.Operation != "Backup" {
		t.Errorf("operation = %q, want Backup", job.Operation)
	}

	resp, err = s.client.Get(consoleBase + "/jobs/" + job.ID)
	if err != nil {
		t.Fatal(err)
	}
	page := readAll(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Integration Backup") || !strings.Contains(page, "DB-"+backupNum) {
		t.Fatalf("job page missing real run: status %d", resp.StatusCode)
	}
	resp, err = s.client.Get(consoleBase + "/events?level=info&category=job")
	if err != nil {
		t.Fatal(err)
	}
	events := readAll(resp)
	if !strings.Contains(events, "Backup started: Integration Backup") || !strings.Contains(events, "Backup completed: Integration Backup") {
		t.Fatal("event log missing real backup start/completion")
	}
	// Activity and completion reports both finish the run; that must still
	// produce exactly one "completed" event.
	resp, err = s.client.Get(consoleBase + "/api/v1/events?category=job&limit=50")
	if err != nil {
		t.Fatal(err)
	}
	var eventList struct {
		Events []struct {
			Message string `json:"message"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(readAll(resp)), &eventList); err != nil {
		t.Fatal(err)
	}
	completions := 0
	for _, ev := range eventList.Events {
		if ev.Message == "Backup completed: Integration Backup" {
			completions++
		}
	}
	if completions != 1 {
		t.Fatalf("expected exactly one completion event for the real backup, got %d", completions)
	}

	// Restart the whole stack. The agent must reuse its persisted JWT, the
	// console must keep the machine and run, and the connection must return.
	s.runCompose(nil, "restart", "console", "proxy", "agent")
	s.waitFor(120*time.Second, "console after restart", func() (bool, error) {
		resp, err := s.client.Get(consoleBase + "/healthz")
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK, nil
	})
	s.waitFor(120*time.Second, "agent to reconnect after restart without re-enrolling", func() (bool, error) {
		api, err := s.machinesAPI()
		if err != nil {
			return false, err
		}
		if len(api.Pending) != 0 {
			return false, fmt.Errorf("agent created a pending enrollment after restart")
		}
		if len(api.Machines) != 1 || api.Machines[0].ID != machineID {
			return false, fmt.Errorf("machine identity changed after restart: %d machines", len(api.Machines))
		}
		mach := api.Machines[0]
		if mach.Status != "active" || !mach.Connected || mach.Settings.AckedVersion == nil {
			return false, fmt.Errorf("reconnected machine state: status=%s connected=%v acked=%v", mach.Status, mach.Connected, mach.Settings.AckedVersion != nil)
		}
		return true, nil
	})
	jobs, err := s.jobsAPI(machineID)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].ID != job.ID {
		t.Fatalf("job history changed after restart: %+v", jobs)
	}
	t.Log("restart preserved the machine identity, credentials and job history; agent reconnected")
}

// --- compose / process helpers ---

func (s *stack) runCompose(extraEnv []string, args ...string) string {
	s.t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-f", s.compose}, args...)...)
	cmd.Dir = s.dir
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.t.Fatalf("docker compose %s failed: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (s *stack) dumpLogs() {
	cmd := exec.Command("docker", "compose", "-f", s.compose, "ps")
	cmd.Dir = s.dir
	if out, err := cmd.CombinedOutput(); err == nil {
		s.t.Logf("docker compose ps:\n%s", out)
	}
	for _, service := range []string{"console", "proxy", "agent"} {
		cmd := exec.Command("docker", "compose", "-f", s.compose, "logs", "--no-log-prefix", "--tail", "80", service)
		cmd.Dir = s.dir
		if out, err := cmd.CombinedOutput(); err == nil {
			s.t.Logf("--- %s logs ---\n%s", service, out)
		}
	}
}

func (s *stack) waitFor(timeout time.Duration, what string, fn func() (bool, error)) {
	s.t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		ok, err := fn()
		if ok && err == nil {
			return
		}
		lastErr = err
		time.Sleep(500 * time.Millisecond)
	}
	s.t.Fatalf("timed out after %s waiting for %s: %v", timeout, what, lastErr)
}

// --- console API helpers ---

func consoleClient(t *testing.T, caPath string) *http.Client {
	t.Helper()
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("could not load test CA")
	}
	jar, _ := cookiejar.New(nil)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "proxy", MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// Public URLs use https://proxy (port 443); the test publishes the
			// TLS proxy on localhost:18443.
			return dialer.DialContext(ctx, "tcp", "127.0.0.1:18443")
		},
	}
	return &http.Client{Transport: tr, Jar: jar, Timeout: 30 * time.Second}
}

func readAll(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func (s *stack) csrf() string {
	s.t.Helper()
	resp, err := s.client.Get(consoleBase + "/settings")
	if err != nil {
		s.t.Fatal(err)
	}
	body := readAll(resp)
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		s.t.Fatal("CSRF token not found in settings page")
	}
	return m[1]
}

type machinesAPIResponse struct {
	Machines []struct {
		ID          string `json:"id"`
		MachineName string `json:"machineName"`
		Status      string `json:"status"`
		Connected   bool   `json:"connected"`
		Settings    struct {
			AckedVersion *int64 `json:"ackedVersion"`
		} `json:"settings"`
	} `json:"machines"`
	Pending []json.RawMessage `json:"pending"`
}

func (s *stack) machinesAPI() (machinesAPIResponse, error) {
	var out machinesAPIResponse
	resp, err := s.client.Get(consoleBase + "/api/v1/machines")
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("machines API status %d", resp.StatusCode)
	}
	return out, json.NewDecoder(resp.Body).Decode(&out)
}

type jobDTO struct {
	ID         string     `json:"id"`
	MachineID  string     `json:"machineId"`
	BackupID   string     `json:"backupId"`
	BackupName string     `json:"backupName"`
	Operation  string     `json:"operation"`
	Status     string     `json:"status"`
	Result     string     `json:"result"`
	EndedAt    *time.Time `json:"endedAt"`
	Error      string     `json:"errorMessage"`
}

func (s *stack) jobsAPI(machineID string) ([]jobDTO, error) {
	resp, err := s.client.Get(consoleBase + "/api/v1/jobs?machine=" + url.QueryEscape(machineID))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jobs API status %d", resp.StatusCode)
	}
	var out struct {
		Jobs []jobDTO `json:"jobs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Jobs, nil
}

// --- agent local API helpers ---

func agentLogin(client *http.Client) (string, error) {
	resp, err := client.Post(agentAPIBase+"/api/v1/auth/login", "application/json", strings.NewReader(`{"password":"`+agentAPIPassword+`","rememberMe":false}`))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("agent login status %d", resp.StatusCode)
	}
	var out struct {
		AccessToken string `json:"AccessToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("agent login returned no access token")
	}
	return out.AccessToken, nil
}

func agentCreateBackup(client *http.Client, accessToken string) (string, error) {
	payload := map[string]any{
		"Backup": map[string]any{
			"Name": "Integration Backup", "Description": "Created by the DupliConsole integration test",
			"Tags": []string{}, "TargetURL": "file:///backup-target", "Sources": []string{"/source-data"},
			"Settings": []map[string]string{
				{"Name": "--no-encryption", "Value": "true"},
				{"Name": "--compression-module", "Value": "zip"},
			},
			"Filters": []any{}, "Metadata": map[string]string{},
		},
		"Schedule": nil,
	}
	b, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, agentAPIBase+"/api/v1/backups", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("create backup status %d: %s", resp.StatusCode, body)
	}
	var out struct {
		ID string `json:"ID"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
		return "", fmt.Errorf("create backup response: %s (%v)", body, err)
	}
	return out.ID, nil
}

func agentStartBackup(client *http.Client, accessToken, backupID string) error {
	req, _ := http.NewRequest(http.MethodPost, agentAPIBase+"/api/v1/backup/"+url.PathEscape(backupID)+"/start?skipQueue=true", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("start backup status %d: %s", resp.StatusCode, body)
	}
	return nil
}

// --- certificate generation ---

func generateCerts(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "DupliConsole Integration CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.crt")
	writePEM(t, caPath, "CERTIFICATE", caDER)

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "proxy"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"proxy", "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caTmpl, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "server.crt"), "CERTIFICATE", serverDER)
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "server.key"), "PRIVATE KEY", keyDER)
	return caPath
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

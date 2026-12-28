package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type collectResult struct {
	MachineID string
	Machine   string
	Jobs      int
	Imported  int
	Skipped   int
	Failed    int
}

type duplicatiConnectorClient struct {
	base   *url.URL
	http   *http.Client
	token  string
	limits int64
}

func parseConnectorURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid Duplicati server URL")
	}
	if u.User != nil {
		return nil, errors.New("do not put a password in the URL")
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		if allowHTTP {
			return nil, errors.New("URL must use http or https")
		}
		return nil, errors.New("URL must use https; enable plain HTTP explicitly only for a trusted local network")
	}
	if u.Host == "" {
		return nil, errors.New("URL must include a host and port")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("URL must not include a query string or fragment")
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

func newDuplicatiConnectorClient(base *url.URL, allowSelfSigned bool) *duplicatiConnectorClient {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if allowSelfSigned {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- explicit admin opt-in for a local self-signed server
	}
	return &duplicatiConnectorClient{
		base: base,
		http: &http.Client{
			Timeout:   25 * time.Second,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		limits: 16 << 20,
	}
}

func (c *duplicatiConnectorClient) endpoint(path string) string {
	return strings.TrimRight(c.base.String(), "/") + path
}

func (c *duplicatiConnectorClient) request(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(path), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.limits+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > c.limits {
		return nil, errors.New("Duplicati response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("Duplicati returned HTTP %d for %s", resp.StatusCode, path)
	}
	return raw, nil
}

func (c *duplicatiConnectorClient) login(ctx context.Context, password string) error {
	body, _ := json.Marshal(map[string]any{"Password": password, "RememberMe": false})
	raw, err := c.request(ctx, http.MethodPost, "/api/v1/auth/login", body)
	if err != nil {
		return err
	}
	var out struct {
		AccessToken string `json:"AccessToken"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || strings.TrimSpace(out.AccessToken) == "" {
		return errors.New("Duplicati login returned no access token")
	}
	c.token = out.AccessToken
	return nil
}

type duplicatiSystemIdentity struct {
	Name      string
	MachineID string
}

func optionDefault(info map[string]any, keys ...string) string {
	for _, listKey := range []string{"Options", "ServerOnlyOptions", "options", "serverOnlyOptions"} {
		arr, ok := info[listKey].([]any)
		if !ok {
			continue
		}
		for _, item := range arr {
			opt, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name := extraString(opt, "Name", "name")
			for _, want := range keys {
				if strings.EqualFold(name, want) || strings.EqualFold(strings.TrimLeft(name, "-"), strings.TrimLeft(want, "-")) {
					if v := extraString(opt, "DefaultValue", "defaultValue", "Value", "value"); v != "" {
						return v
					}
				}
			}
		}
	}
	return ""
}

func (c *duplicatiConnectorClient) systemInfo(ctx context.Context) (duplicatiSystemIdentity, error) {
	var out duplicatiSystemIdentity
	raw, err := c.request(ctx, http.MethodGet, "/api/v1/systeminfo", nil)
	if err != nil {
		return out, err
	}
	var info map[string]any
	if err := json.Unmarshal(raw, &info); err != nil {
		return out, nil // system info is optional for collection
	}
	out.Name = extraString(info, "MachineName", "machineName")
	out.MachineID = extraString(info, "MachineID", "MachineId", "machineId")
	if out.MachineID == "" {
		out.MachineID = optionDefault(info, "machine-id", "--machine-id")
	}
	if out.Name == "" {
		out.Name = optionDefault(info, "machine-name", "--machine-name")
	}
	return out, nil
}

// serverSettingsMachineID is only present on versions/configurations that
// explicitly store --machine-id server-side. Failure is non-fatal.
func (c *duplicatiConnectorClient) serverSettingsMachineID(ctx context.Context) string {
	raw, err := c.request(ctx, http.MethodGet, "/api/v1/serversettings", nil)
	if err != nil {
		return ""
	}
	var settings map[string]any
	if json.Unmarshal(raw, &settings) != nil {
		return ""
	}
	return extraString(settings, "--machine-id", "machine-id", "MachineID", "machineId")
}

type duplicatiBackupInfo struct {
	Backup struct {
		ID   string `json:"ID"`
		Name string `json:"Name"`
	} `json:"Backup"`
	Schedule *struct {
		Repeat  string `json:"Repeat"`
		Rule    string `json:"Rule"`
		Time    string `json:"Time"`
		LastRun string `json:"LastRun"`
	} `json:"Schedule"`
}

func (c *duplicatiConnectorClient) backups(ctx context.Context) ([]duplicatiBackupInfo, error) {
	raw, err := c.request(ctx, http.MethodGet, "/api/v1/backups", nil)
	if err != nil {
		return nil, err
	}
	var out []duplicatiBackupInfo
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode Duplicati backups: %w", err)
	}
	return out, nil
}

type duplicatiLogEntry struct {
	Message json.RawMessage `json:"Message"`
}

func (c *duplicatiConnectorClient) backupReports(ctx context.Context, backupID string) ([][]byte, error) {
	raw, err := c.request(ctx, http.MethodGet, "/api/v1/backup/"+url.PathEscape(backupID)+"/log?pagesize=999", nil)
	if err != nil {
		return nil, err
	}
	var entries []duplicatiLogEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("decode Duplicati log: %w", err)
	}
	reports := make([][]byte, 0, len(entries))
	for _, entry := range entries {
		msg := bytes.TrimSpace(entry.Message)
		if len(msg) == 0 {
			continue
		}
		// The log API wraps the report JSON as a string. Some versions return
		// it as an object instead.
		if msg[0] == '"' {
			var s string
			if err := json.Unmarshal(msg, &s); err != nil {
				continue
			}
			msg = []byte(s)
		}
		// Two shapes exist in the wild:
		//  1. wrapped completion report: {"Data": {...}, "Extra": {...}}
		//  2. flat logged result: {"MainOperation":"Backup",...} (LogData table)
		// Accept both; flat results are wrapped with metadata after the target
		// machine is resolved.
		var parsed map[string]any
		if json.Unmarshal(msg, &parsed) != nil {
			continue
		}
		_, wrapped := parsed["Data"].(map[string]any)
		_, flat := parsed["ParsedResult"]
		if !wrapped && !flat {
			continue
		}
		reports = append(reports, msg)
	}
	return reports, nil
}

// startBackup asks Duplicati to queue/run a backup and returns its task id.
func (c *duplicatiConnectorClient) startBackup(ctx context.Context, backupID string) (int64, error) {
	raw, err := c.request(ctx, http.MethodPost, "/api/v1/backup/"+url.PathEscape(backupID)+"/run", nil)
	if err != nil {
		return 0, err
	}
	var out struct {
		Status string `json:"Status"`
		ID     int64  `json:"ID"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, errors.New("Duplicati did not return a task id")
	}
	if out.ID == 0 {
		return 0, errors.New("Duplicati did not return a task id")
	}
	return out.ID, nil
}

// stopTask asks Duplicati to stop a task started by this console.
func (c *duplicatiConnectorClient) stopTask(ctx context.Context, taskID int64) error {
	_, err := c.request(ctx, http.MethodPost, "/api/v1/task/"+strconv.FormatInt(taskID, 10)+"/stop", nil)
	return err
}

var intervalToken = regexp.MustCompile(`(\d+)([smhDWMY])`)

// parseDuplicatiScheduleTime extracts the UTC HH:MM time from Duplicati's
// schedule Time field (ISO timestamp or bare time).
func parseDuplicatiScheduleTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			if t.Year() <= 1 {
				return ""
			}
			return t.UTC().Format("15:04")
		}
	}
	for _, layout := range []string{"15:04:05", "15:04"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC().Format("15:04")
		}
	}
	return ""
}

// parseRepeatMinutes mirrors Duplicati's repeat notation, e.g. 1D, 12h, 1W.
func parseRepeatMinutes(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if n, err := strconv.Atoi(raw); err == nil {
		return n / 60
	}
	total := 0
	for _, m := range intervalToken.FindAllStringSubmatch(raw, -1) {
		n, _ := strconv.Atoi(m[1])
		switch m[2] {
		case "s":
			total += n / 60
		case "m":
			total += n
		case "h":
			total += n * 60
		case "D":
			total += n * 1440
		case "W":
			total += n * 7 * 1440
		case "M":
			total += n * 30 * 1440
		case "Y":
			total += n * 365 * 1440
		}
	}
	if total > 43200 {
		total = 43200
	}
	return total
}

// duplicatiReportBackupID aligns the API's numeric database id with the
// "DB-<id>" value Duplicati puts in agent completion reports.
func duplicatiReportBackupID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return id
	}
	for _, r := range id {
		if r < '0' || r > '9' {
			return id
		}
	}
	return "DB-" + id
}

func stringSliceFromAny(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// wrapHistoricalReport converts a flat LogData result into the completion
// report shape consumed by the normal ingestion path. Wrapped input from other
// Duplicati versions is passed through with missing metadata filled in.
func wrapHistoricalReport(raw []byte, machine Machine, b duplicatiBackupInfo, machineName string) ([]byte, error) {
	var flat map[string]any
	if err := json.Unmarshal(raw, &flat); err != nil {
		return nil, err
	}
	extra := map[string]any{
		"OperationName": defaultString(extraString(flat, "MainOperation", "OperationName"), "Backup"),
		"machine-id":    machine.ReportedMachineID,
		"machine-name":  machineName,
		"backup-id":     duplicatiReportBackupID(b.Backup.ID),
		"backup-name":   b.Backup.Name,
	}
	if data, ok := flat["Data"].(map[string]any); ok {
		_ = data
		existing, _ := flat["Extra"].(map[string]any)
		if existing == nil {
			existing = map[string]any{}
		}
		for k, v := range extra {
			if _, ok := existing[k]; !ok {
				existing[k] = v
			}
		}
		flat["Extra"] = existing
		if _, ok := flat["LogLines"]; !ok {
			flat["LogLines"] = stringSliceFromAny(data["Messages"])
		}
		return json.Marshal(flat)
	}
	if flat["LogLines"] == nil {
		flat["LogLines"] = stringSliceFromAny(flat["Messages"])
	}
	return json.Marshal(map[string]any{
		"Data":      flat,
		"Extra":     extra,
		"LogLines":  stringSliceFromAny(flat["Messages"]),
		"Exception": nil,
	})
}

// collectFromDuplicati imports backup history from a live Duplicati HTTP API.
// It is intentionally a pull operation: reporting settings are not modified.
func (s *Server) collectFromDuplicati(ctx context.Context, existingMachineID, rawURL, password string, allowSelfSigned, allowHTTP, persist bool) (collectResult, error) {
	now := time.Now().UTC()
	if strings.TrimSpace(password) == "" && existingMachineID != "" {
		c, err := s.store.GetConnector(ctx, existingMachineID)
		if err == nil && c.Password != "" {
			password, err = s.decryptSetting(ctx, c.Password)
			if err != nil {
				return collectResult{}, errors.New("stored connector password could not be decrypted")
			}
		}
	}
	if strings.TrimSpace(password) == "" {
		return collectResult{}, errors.New("Duplicati password is required")
	}
	base, err := parseConnectorURL(rawURL, allowHTTP)
	if err != nil {
		return collectResult{}, err
	}
	client := newDuplicatiConnectorClient(base, allowSelfSigned)
	if err := client.login(ctx, password); err != nil {
		return collectResult{}, err
	}
	sys, _ := client.systemInfo(ctx)
	sysName := sys.Name
	reportedID := sys.MachineID
	if reportedID == "" {
		reportedID = client.serverSettingsMachineID(ctx)
	}
	backups, err := client.backups(ctx)
	if err != nil {
		return collectResult{}, err
	}
	type fetched struct {
		backup  duplicatiBackupInfo
		reports [][]byte
		err     error
	}
	all := make([]fetched, 0, len(backups))
	reportedName := sysName
	for _, b := range backups {
		reports, err := client.backupReports(ctx, b.Backup.ID)
		all = append(all, fetched{backup: b, reports: reports, err: err})
		for _, raw := range reports {
			var rep completionReport
			if json.Unmarshal(raw, &rep) != nil || rep.Extra == nil {
				continue
			}
			if id := extraString(rep.Extra, "machine-id", "MachineId"); id != "" && reportedID == "" {
				reportedID = id
			}
			if name := extraString(rep.Extra, "machine-name", "MachineName"); name != "" && reportedName == sysName {
				reportedName = name
			}
		}
	}
	if reportedName == "" {
		reportedName = base.Hostname()
	}
	findActive := func() (Machine, bool) {
		if reportedID != "" {
			if m, err := s.store.FindMachineByReportedID(ctx, reportedID); err == nil {
				return m, true
			}
		}
		if reportedName != "" {
			if m, err := s.store.FindMachineByName(ctx, reportedName); err == nil {
				return m, true
			}
		}
		return Machine{}, false
	}
	fallbackID := reportedID
	if fallbackID == "" {
		fallbackID = "direct-" + sha256Hex(base.String() + "|" + sysName)[:16]
	}
	var machine Machine
	oldConnectorMachineID := ""
	if existingMachineID != "" {
		oldConnectorMachineID = existingMachineID
		existing, err := s.store.GetMachine(ctx, existingMachineID)
		if err != nil {
			return collectResult{}, err
		}
		if existing.Status == StatusActive {
			machine = existing
		} else if m, ok := findActive(); ok {
			// A revoked provisional duplicate was previously used by the
			// connector. Reattach to the real active machine instead of
			// writing history into a revoked record.
			machine = m
		} else {
			machine, err = s.store.EnsureDirectMachine(ctx, fallbackID, reportedName, now)
			if err != nil {
				return collectResult{}, err
			}
		}
	} else if m, ok := findActive(); ok {
		machine = m
	} else {
		machine, err = s.store.EnsureDirectMachine(ctx, fallbackID, reportedName, now)
		if err != nil {
			return collectResult{}, err
		}
	}
	if reportedID != "" {
		_ = s.store.PromoteProvisionalMachine(ctx, machine.ID, reportedID, reportedName)
	}
	res := collectResult{MachineID: machine.ID, Machine: machine.DisplayName(), Jobs: len(backups)}
	var failures []string
	for _, f := range all {
		if f.err != nil {
			res.Failed++
			failures = append(failures, f.backup.Backup.ID+": "+f.err.Error())
			continue
		}
		for _, raw := range f.reports {
			body, wrapErr := wrapHistoricalReport(raw, machine, f.backup, reportedName)
			if wrapErr != nil {
				res.Failed++
				failures = append(failures, f.backup.Backup.ID+": "+wrapErr.Error())
				continue
			}
			_, changed, err := s.store.IngestHistoricalCompletion(ctx, machine.ID, body, now)
			if err != nil {
				res.Failed++
				failures = append(failures, f.backup.Backup.ID+": "+err.Error())
				continue
			}
			if changed {
				res.Imported++
			} else {
				res.Skipped++
			}
		}
		// Import the repeat interval, weekday rule and time while preserving
		// operator notification preferences for this job.
		if f.backup.Schedule != nil {
			rule, _ := s.store.GetJobRule(ctx, machine.ID, duplicatiReportBackupID(f.backup.Backup.ID))
			rule.BackupName = f.backup.Backup.Name
			if minutes := parseRepeatMinutes(f.backup.Schedule.Repeat); minutes > 0 {
				rule.ScheduleMinutes = minutes
			}
			if scheduleTime := parseDuplicatiScheduleTime(f.backup.Schedule.Time); scheduleTime != "" {
				rule.ScheduleTime = scheduleTime
			}
			if days, err := normalizeScheduleDays(f.backup.Schedule.Rule); err == nil && days != "" {
				rule.ScheduleDays = days
			}
			_ = s.store.SetJobRule(ctx, rule, now)
		}
	}
	lastErr := strings.Join(failures, "; ")
	if persist {
		encPass, err := s.encryptSetting(ctx, password)
		if err != nil {
			return res, err
		}
		conn := Connector{
			MachineID: machine.ID, URL: base.String(), AllowSelfSigned: allowSelfSigned, AllowHTTP: allowHTTP,
			Password: encPass,
		}
		if err := s.store.SaveConnector(ctx, conn, now); err != nil {
			return res, err
		}
		if oldConnectorMachineID != "" && oldConnectorMachineID != machine.ID {
			_ = s.store.DeleteConnector(ctx, oldConnectorMachineID)
		}
		if err := s.store.ConnectorCollected(ctx, machine.ID, lastErr, now); err != nil {
			return res, err
		}
	}
	_ = s.store.AddEvent(ctx, "info", "backup", machine.ID, fmt.Sprintf("Collected backup logs from %s: %d new, %d existing, %d failed", base.Host, res.Imported, res.Skipped, res.Failed), now)
	if len(failures) > 0 && res.Imported == 0 {
		return res, errors.New("some backup logs could not be collected")
	}
	return res, nil
}

func (s *Server) handleCollectLogs(w http.ResponseWriter, r *http.Request, _ Session) {
	if bulk := strings.TrimSpace(r.PostForm.Get("bulk_hosts")); bulk != "" {
		s.handleBulkCollectLogs(r.Context(), w, r, bulk)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	existing := r.PostForm.Get("machine_id")
	rawURL := strings.TrimSpace(r.PostForm.Get("url"))
	password := r.PostForm.Get("password")
	allowSelfSigned := r.PostForm.Get("allow_self_signed") == "1"
	allowHTTP := r.PostForm.Get("allow_http") == "1"
	persist := r.PostForm.Get("collect_only") != "1"
	if existing != "" {
		if c, err := s.store.GetConnector(ctx, existing); err == nil {
			if rawURL == "" {
				rawURL = c.URL
			}
			allowSelfSigned = allowSelfSigned || c.AllowSelfSigned
			allowHTTP = allowHTTP || c.AllowHTTP
		}
	}
	res, err := s.collectFromDuplicati(ctx, existing, rawURL, password, allowSelfSigned, allowHTTP, persist)
	if err != nil {
		s.log.Warn("collect Duplicati backup logs failed", "err", err)
		if existing != "" {
			_ = s.store.ConnectorCollected(ctx, existing, err.Error(), time.Now().UTC())
		}
		where := "/settings"
		if existing != "" {
			where = "/machines/" + existing
		}
		s.redirect(w, r, where, map[string][]string{"err": {"collect_failed"}})
		return
	}
	where := "/machines/" + res.MachineID
	s.redirect(w, r, where, map[string][]string{"ok": {"collected"}})
}

func (s *Server) handleBulkCollectLogs(ctx context.Context, w http.ResponseWriter, r *http.Request, bulk string) {
	password := r.PostForm.Get("password")
	if strings.TrimSpace(password) == "" {
		s.redirect(w, r, "/settings#direct-import", map[string][]string{"err": {"collect_failed"}})
		return
	}
	allowSelfSigned := r.PostForm.Get("allow_self_signed") == "1"
	allowHTTP := r.PostForm.Get("allow_http") == "1"
	seen := map[string]bool{}
	var hosts []string
	for _, line := range strings.Split(strings.ReplaceAll(bulk, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		hosts = append(hosts, line)
		if len(hosts) >= 50 {
			break
		}
	}
	if len(hosts) == 0 {
		s.redirect(w, r, "/settings#direct-import", map[string][]string{"err": {"collect_failed"}})
		return
	}
	now := time.Now().UTC()
	const (
		bulkWorkers    = 4
		perHostTimeout = 45 * time.Second
	)
	errs := make([]error, len(hosts))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := bulkWorkers
	if len(hosts) < workers {
		workers = len(hosts)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				hostCtx, cancel := context.WithTimeout(ctx, perHostTimeout)
				_, err := s.collectFromDuplicati(hostCtx, "", hosts[idx], password, allowSelfSigned, allowHTTP, false)
				cancel()
				errs[idx] = err
			}
		}()
	}
	for i := range hosts {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	succeeded, failed := 0, 0
	var errorsList []string
	for i, err := range errs {
		if err != nil {
			failed++
			errorsList = append(errorsList, hosts[i]+": "+err.Error())
			s.log.Warn("bulk collect failed", "host", hosts[i], "err", err)
			continue
		}
		succeeded++
	}
	level := "info"
	if failed > 0 {
		level = "warning"
	}
	msg := fmt.Sprintf("Bulk direct import checked %d host(s): %d succeeded, %d failed", len(hosts), succeeded, failed)
	if len(errorsList) > 0 {
		msg += "; " + strings.Join(errorsList, "; ")
	}
	_ = s.store.AddEvent(ctx, level, "backup", "", msg, now)
	if succeeded == 0 {
		s.redirect(w, r, "/settings#direct-import", map[string][]string{"err": {"collect_failed"}})
		return
	}
	s.redirect(w, r, "/settings#direct-import", map[string][]string{"ok": {"bulk_collected"}})
}

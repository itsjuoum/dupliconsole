package console

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var monitoringKinds = map[string]bool{"missed": true, "modified_files": true, "duration": true}

func parseMonitoringProfileForm(r *http.Request, ctx context.Context, store *Store) (MonitoringProfile, error) {
	p := MonitoringProfile{
		Name:           cleanField(r.PostForm.Get("name"), 120),
		Kind:           strings.TrimSpace(r.PostForm.Get("kind")),
		Enabled:        r.PostForm.Get("enabled") == "1",
		MachinePattern: cleanField(r.PostForm.Get("machine_pattern"), 1000),
		BackupPattern:  cleanField(r.PostForm.Get("backup_pattern"), 1000),
	}
	if p.Name == "" || !monitoringKinds[p.Kind] {
		return p, errors.New("name and a valid monitoring type are required")
	}
	learning, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("learning_reports")))
	if err != nil || learning < 3 || learning > 100 {
		return p, errors.New("initial learning reports must be between 3 and 100")
	}
	threshold, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("threshold_percent")))
	if err != nil || threshold < 1 || threshold > 99 {
		return p, errors.New("threshold must be between 1% and 99%")
	}
	tolerance, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("tolerance")))
	if err != nil || tolerance < 1 || tolerance > 10 {
		return p, errors.New("tolerance must be between 1 and 10")
	}
	p.LearningReports, p.ThresholdPercent, p.Tolerance = learning, threshold, tolerance
	machines, err := store.ListMachines(ctx)
	if err != nil {
		return p, err
	}
	known := map[string]bool{}
	for _, m := range machines {
		known[m.ID] = true
	}
	seenMachine := map[string]bool{}
	for _, id := range r.PostForm["machine_ids"] {
		id = strings.TrimSpace(id)
		if id == "" || seenMachine[id] || !known[id] {
			continue
		}
		seenMachine[id] = true
		p.Machines = append(p.Machines, id)
	}
	seenBackup := map[string]bool{}
	for _, raw := range r.PostForm["backup_refs"] {
		machineID, backupID, ok := strings.Cut(strings.TrimSpace(raw), "|")
		if !ok || !known[machineID] || strings.TrimSpace(backupID) == "" {
			continue
		}
		key := machineID + "|" + backupID
		if seenBackup[key] {
			continue
		}
		seenBackup[key] = true
		p.Backups = append(p.Backups, RestoreTestBackupRef{MachineID: machineID, BackupID: backupID})
	}
	return p, nil
}

func monitoringProfileViewFor(p MonitoringProfile) monitoringProfileView {
	v := monitoringProfileView{
		MonitoringProfile: p, KindLabel: monitorKindLabel(p.Kind),
		FilterSummary:    "All backups",
		SelectedMachines: map[string]bool{},
		SelectedBackups:  map[string]bool{},
	}
	for _, id := range p.Machines {
		v.SelectedMachines[id] = true
	}
	for _, ref := range p.Backups {
		v.SelectedBackups[ref.MachineID+"|"+ref.BackupID] = true
	}
	if p.HasFilters() {
		var parts []string
		if len(p.Machines) > 0 {
			parts = append(parts, fmt.Sprintf("%d machines", len(p.Machines)))
		}
		if len(p.Backups) > 0 {
			parts = append(parts, fmt.Sprintf("%d backups", len(p.Backups)))
		}
		if p.MachinePattern != "" {
			parts = append(parts, "machine pattern "+p.MachinePattern)
		}
		if p.BackupPattern != "" {
			parts = append(parts, "backup pattern "+p.BackupPattern)
		}
		v.FilterSummary = "Filtered: " + strings.Join(parts, ", ")
	}
	state := "Enabled"
	if !p.Enabled {
		state = "Disabled"
	}
	v.ActionSummary = fmt.Sprintf("%s · learning %d · threshold %d%% · tolerance %d", state, p.LearningReports, p.ThresholdPercent, p.Tolerance)
	return v
}

func parsePreviewBackupKey(key string) (string, string, bool) {
	machineID, backupID, ok := strings.Cut(strings.TrimSpace(key), "|")
	if !ok || machineID == "" || backupID == "" {
		return "", "", false
	}
	return machineID, backupID, true
}

func buildMonitoringPreview(kind string, analysis monitorAnalysis, learning int) *monitoringPreviewView {
	v := &monitoringPreviewView{
		Kind: kind, Title: monitorKindLabel(kind), Subtitle: "Replayed over the most recent reports; hover a dot for measured, expected, normal range and verdict",
	}
	if len(analysis.Points) == 0 {
		v.Summary = "No terminal backup reports to preview."
		return v
	}
	v.HasData = true
	if analysis.Judged == 0 {
		v.Summary = fmt.Sprintf("Nothing judged yet: learning needs %d reports before this profile starts judging.", learning)
	} else {
		v.Summary = fmt.Sprintf("%d of the %d judged reports would have been reported.", analysis.Flagged, analysis.Judged)
	}
	maxVal := 0.0
	hasBaseline := false
	for _, p := range analysis.Points {
		for _, val := range []float64{p.Sample.Value, p.Expected, p.Low, p.High} {
			if val > maxVal {
				maxVal = val
			}
		}
		if !p.Learning && p.High > 0 {
			hasBaseline = true
		}
	}
	if maxVal <= 0 {
		maxVal = 1
	}
	const left, right, top, bottom = 6, 354, 12, 80
	plotW := right - left
	xAt := func(i int) int {
		if len(analysis.Points) <= 1 {
			return left + plotW/2
		}
		return left + int((float64(i)+0.5)*float64(plotW)/float64(len(analysis.Points)))
	}
	yAt := func(val float64) int {
		if val < 0 {
			val = 0
		}
		if val > maxVal {
			val = maxVal
		}
		return bottom - int(val/maxVal*float64(bottom-top))
	}
	var upper, lower, expectedCoords, measuredCoords []string
	points := make([]monitoringPreviewPoint, 0, len(analysis.Points))
	for i, p := range analysis.Points {
		x := xAt(i)
		expY, lowY, highY, valY := yAt(p.Expected), yAt(p.Low), yAt(p.High), yAt(p.Sample.Value)
		measured := monitorFormatValue(kind, p.Sample.Value)
		expected := monitorFormatValue(kind, p.Expected)
		rangeText := monitorFormatValue(kind, p.Low) + " – " + monitorFormatValue(kind, p.High)
		verdict := "Normal"
		switch {
		case p.Learning:
			verdict = "Learning"
		case p.NewLevel:
			verdict = "New level"
		case p.Verdict == "slow_increase":
			verdict = "Slow increase"
		case p.Verdict == "above":
			if kind == "missed" {
				verdict = "Missed"
			} else {
				verdict = "Above range"
			}
		case p.Verdict == "below":
			verdict = "Below range"
		}
		tooltip := fmt.Sprintf("%s · expected %s · normal %s · %s", measured, expected, rangeText, verdict)
		points = append(points, monitoringPreviewPoint{
			X: x, Y: valY, ExpectedY: expY, LowY: lowY, HighY: highY,
			Label: p.Sample.Label, Measured: measured, Expected: expected, Range: rangeText,
			Verdict: verdict, Tooltip: tooltip, Flagged: p.Flagged, Learning: p.Learning, NewLevel: p.NewLevel,
		})
		if !p.Learning && hasBaseline {
			upper = append(upper, fmt.Sprintf("%d,%d", x, highY))
			lower = append(lower, fmt.Sprintf("%d,%d", x, lowY))
			expectedCoords = append(expectedCoords, fmt.Sprintf("%d,%d", x, expY))
		}
		measuredCoords = append(measuredCoords, fmt.Sprintf("%d,%d", x, valY))
	}
	if len(upper) > 0 {
		var band []string
		band = append(band, upper...)
		for i := len(lower) - 1; i >= 0; i-- {
			band = append(band, lower[i])
		}
		v.Band = strings.Join(band, " ")
		v.ExpectedLine = strings.Join(expectedCoords, " ")
	}
	v.MeasuredLine = strings.Join(measuredCoords, " ")
	v.Points = points
	if kind == "duration" {
		v.ShowSlow = true
		slowMax := analysis.SlowLimit
		for _, p := range analysis.Points {
			if !p.Learning && p.SlowSum > slowMax {
				slowMax = p.SlowSum
			}
		}
		if slowMax <= 0 {
			slowMax = 1
		}
		slowY := func(val float64) int {
			if val < 0 {
				val = 0
			}
			if val > slowMax {
				val = slowMax
			}
			return bottom - int(val/slowMax*float64(bottom-top))
		}
		v.SlowLimitY = slowY(analysis.SlowLimit)
		var coords []string
		for i, p := range analysis.Points {
			if p.Learning {
				continue
			}
			x := xAt(i)
			y := slowY(p.SlowSum)
			coords = append(coords, fmt.Sprintf("%d,%d", x, y))
			v.SlowPoints = append(v.SlowPoints, chartPoint{
				X: x, Y: y, Label: p.Sample.Label,
				Display: fmt.Sprintf("Accumulated increase %.1f / limit %.1f", p.SlowSum, analysis.SlowLimit),
				Title:   fmt.Sprintf("%s: accumulated increase %.1f of %.1f", p.Sample.Label, p.SlowSum, analysis.SlowLimit),
				Class:   "point-primary",
			})
		}
		v.SlowLine = strings.Join(coords, " ")
	}
	return v
}

func (s *Server) handleMonitoring(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	profiles, err := s.store.ListMonitoringProfiles(ctx)
	if err != nil {
		s.pageLoadError(w, r, "monitoring profiles", err)
		return
	}
	page := monitoringPage{basePage: s.newBasePage(r, "Monitoring", "alerts", false)}
	editID, _ := strconv.ParseInt(q.Get("profile"), 10, 64)
	for _, p := range profiles {
		v := monitoringProfileViewFor(p)
		page.Profiles = append(page.Profiles, v)
		if p.ID == editID {
			copy := v
			page.EditProfile = &copy
		}
	}
	if page.EditProfile == nil {
		def := monitoringProfileViewFor(MonitoringProfile{
			Kind: "missed", Enabled: true, LearningReports: 7, ThresholdPercent: 30, Tolerance: 3,
		})
		page.EditProfile = &def
	}
	if page.Machines, err = s.store.ListMachines(ctx); err != nil {
		s.pageLoadError(w, r, "monitoring machines", err)
		return
	}
	page.Backups = policyBackupOptions(ctx, s.store, page.Machines)
	page.PreviewKind = strings.TrimSpace(q.Get("kind"))
	if !monitoringKinds[page.PreviewKind] {
		page.PreviewKind = "missed"
	}
	page.PreviewLearning = 7
	if n, err := strconv.Atoi(q.Get("learning")); err == nil && n >= 3 && n <= 100 {
		page.PreviewLearning = n
	}
	page.PreviewThreshold = 30
	if n, err := strconv.Atoi(q.Get("threshold")); err == nil && n >= 1 && n <= 99 {
		page.PreviewThreshold = n
	}
	page.PreviewTolerance = 3
	if n, err := strconv.Atoi(q.Get("tolerance")); err == nil && n >= 1 && n <= 10 {
		page.PreviewTolerance = n
	}
	page.PreviewBackup = strings.TrimSpace(q.Get("backup"))
	if page.PreviewBackup == "" && len(page.Backups) > 0 {
		page.PreviewBackup = page.Backups[0].Key
	}
	if q.Get("preview") == "1" {
		if machineID, backupID, ok := parsePreviewBackupKey(page.PreviewBackup); ok {
			if _, err := s.store.GetMachine(ctx, machineID); err == nil {
				runs, err := s.store.MonitoringRuns(ctx, machineID, backupID, 112)
				if err == nil {
					samples := buildMonitoringSamples(page.PreviewKind, runs)
					analysis := analyseMonitoring(page.PreviewKind, samples, page.PreviewLearning, page.PreviewThreshold, page.PreviewTolerance)
					page.Preview = buildMonitoringPreview(page.PreviewKind, analysis, page.PreviewLearning)
				}
			}
		}
	}
	s.render(w, r, "monitoring.html", page)
}

func (s *Server) handleMonitoringProfileCreate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	p, err := parseMonitoringProfileForm(r, ctx, s.store)
	if err != nil {
		s.redirect(w, r, "/monitoring", map[string][]string{"err": {"monitoring_invalid"}})
		return
	}
	if _, err := s.store.CreateMonitoringProfile(ctx, p, now); err != nil {
		s.pageLoadError(w, r, "create monitoring profile", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", fmt.Sprintf("Monitoring profile created: %s", p.Name), now)
	s.checkMonitoringProfiles(ctx, now)
	s.redirect(w, r, "/monitoring", map[string][]string{"ok": {"monitoring_saved"}})
}

func (s *Server) handleMonitoringProfileUpdate(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/monitoring", map[string][]string{"err": {"not_found"}})
		return
	}
	if _, err := s.store.GetMonitoringProfile(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/monitoring", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		s.pageLoadError(w, r, "monitoring profile", err)
		return
	}
	p, err := parseMonitoringProfileForm(r, ctx, s.store)
	if err != nil {
		s.redirect(w, r, fmt.Sprintf("/monitoring?profile=%d", id), map[string][]string{"err": {"monitoring_invalid"}})
		return
	}
	p.ID = id
	if err := s.store.UpdateMonitoringProfile(ctx, p, now); err != nil {
		s.pageLoadError(w, r, "update monitoring profile", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", fmt.Sprintf("Monitoring profile updated: %s", p.Name), now)
	s.checkMonitoringProfiles(ctx, now)
	s.redirect(w, r, "/monitoring", map[string][]string{"ok": {"monitoring_saved"}})
}

func (s *Server) handleMonitoringProfileDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.redirect(w, r, "/monitoring", map[string][]string{"err": {"not_found"}})
		return
	}
	if err := s.store.DeleteMonitoringProfile(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/monitoring", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		s.pageLoadError(w, r, "delete monitoring profile", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "alert", "", "Monitoring profile deleted", time.Now().UTC())
	s.redirect(w, r, "/monitoring", map[string][]string{"ok": {"monitoring_deleted"}})
}

func (s *Server) checkMonitoringProfiles(ctx context.Context, now time.Time) {
	profiles, err := s.store.ListMonitoringProfiles(ctx)
	if err != nil {
		s.log.Warn("load monitoring profiles", "err", err)
		return
	}
	if len(profiles) == 0 {
		return
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		s.log.Warn("load machines for monitoring profiles", "err", err)
		return
	}
	activeFPs := map[string]bool{}
	for _, p := range profiles {
		if !p.Enabled {
			continue
		}
		for _, job := range s.store.monitoringJobsForProfile(ctx, p, machines) {
			runs, err := s.store.MonitoringRuns(ctx, job.Machine.ID, job.BackupID, 112)
			if err != nil || len(runs) == 0 {
				continue
			}
			name := job.BackupName
			if name == "" {
				name = job.BackupID
			}
			if p.Kind == "missed" {
				samples := buildMonitoringSamples("missed", runs)
				fp := fmt.Sprintf("monitor:%d:%s:%s:missed", p.ID, job.Machine.ID, job.BackupID)
				activeFPs[fp] = true
				if len(samples) < p.LearningReports {
					_ = s.store.ResolveAlert(ctx, fp, now)
					continue
				}
				base := samples
				if len(base) > 56 {
					base = base[len(base)-56:]
				}
				vals := make([]float64, len(base))
				for i := range base {
					vals[i] = base[i].Value
				}
				_, _, high := monitorLimit("missed", vals, p.ThresholdPercent, p.Tolerance)
				latest := runs[len(runs)-1]
				lastAt := latest.StartedAt
				if latest.EndedAt != nil {
					lastAt = *latest.EndedAt
				}
				gap := now.Sub(lastAt).Seconds()
				if gap < 0 {
					gap = 0
				}
				if high > 0 && gap > high {
					_, _, _ = s.store.RaiseAlert(ctx, Alert{
						Fingerprint: fp, Kind: "backup_overdue", Severity: "warning",
						MachineID: job.Machine.ID, BackupID: job.BackupID, BackupName: name, RunID: latest.ID,
						Title: "Backup missed: " + name,
						Detail: fmt.Sprintf("Profile %q expects a backup within %s (normal interval median %s, threshold %d%%, tolerance %d). Last report was %s ago.",
							p.Name, durationShort(time.Duration(high*float64(time.Second))), durationShort(time.Duration(monitorMedianValue(vals)*float64(time.Second))), p.ThresholdPercent, p.Tolerance, durationShort(time.Duration(gap*float64(time.Second)))),
					}, now)
				} else {
					_ = s.store.ResolveAlert(ctx, fp, now)
				}
				continue
			}
			samples := buildMonitoringSamples(p.Kind, runs)
			analysis := analyseMonitoring(p.Kind, samples, p.LearningReports, p.ThresholdPercent, p.Tolerance)
			fp := fmt.Sprintf("monitor:%d:%s:%s:%s", p.ID, job.Machine.ID, job.BackupID, p.Kind)
			activeFPs[fp] = true
			if len(analysis.Points) == 0 {
				_ = s.store.ResolveAlert(ctx, fp, now)
				continue
			}
			last := analysis.Points[len(analysis.Points)-1]
			if last.Learning || !last.Flagged {
				_ = s.store.ResolveAlert(ctx, fp, now)
				continue
			}
			alertKind := "backup_changed_files"
			title := "Unusual number of changed files: " + name
			what := fmt.Sprintf("reported %s changed files", monitorFormatValue(p.Kind, last.Sample.Value))
			if p.Kind == "duration" {
				alertKind = "backup_slow"
				title = "Backup slower than usual: " + name
				what = fmt.Sprintf("took %s", monitorFormatValue(p.Kind, last.Sample.Value))
			}
			verdict := "outside the normal range"
			if last.Verdict == "slow_increase" {
				verdict = "crossed the slow-increase limit"
			} else if last.NewLevel {
				verdict = "started a new level after three reports in the same direction"
			}
			detail := fmt.Sprintf("Profile %q (learning %d, threshold %d%%, tolerance %d): latest run %s; expected %s, normal range %s – %s; %s.",
				p.Name, p.LearningReports, p.ThresholdPercent, p.Tolerance, what, monitorFormatValue(p.Kind, last.Expected), monitorFormatValue(p.Kind, last.Low), monitorFormatValue(p.Kind, last.High), verdict)
			_, _, _ = s.store.RaiseAlert(ctx, Alert{
				Fingerprint: fp, Kind: alertKind, Severity: "warning",
				MachineID: job.Machine.ID, BackupID: job.BackupID, BackupName: name, RunID: last.Sample.RunID,
				Title: title, Detail: detail,
			}, now)
		}
	}
	// Resolve alerts left behind by disabled or deleted profiles.
	if alerts, err := s.store.ListAlerts(ctx, AlertFilter{Limit: 500}); err == nil {
		for _, a := range alerts {
			if strings.HasPrefix(a.Fingerprint, "monitor:") && !activeFPs[a.Fingerprint] {
				_ = s.store.ResolveAlert(ctx, a.Fingerprint, now)
			}
		}
	}
}

func monitorMedianValue(values []float64) float64 {
	return medianValue(values)
}

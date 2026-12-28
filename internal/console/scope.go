package console

import (
	"context"
	"time"
)

func filterMachinesForViewer(machines []Machine, v Viewer) []Machine {
	if v.Unrestricted() {
		return machines
	}
	out := make([]Machine, 0, len(machines))
	for _, m := range machines {
		if v.Allows(m) {
			out = append(out, m)
		}
	}
	return out
}

func machineIDSet(machines []Machine) map[string]bool {
	out := make(map[string]bool, len(machines))
	for _, m := range machines {
		out[m.ID] = true
	}
	return out
}

func machineIDsFromSet(ids map[string]bool) []string {
	if ids == nil {
		return nil
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out
}

func filterRunsByMachineSet(runs []Run, allowed map[string]bool) []Run {
	if allowed == nil {
		return runs
	}
	out := make([]Run, 0, len(runs))
	for _, r := range runs {
		if allowed[r.MachineID] {
			out = append(out, r)
		}
	}
	return out
}

func filterRunsForViewer(runs []Run, v Viewer) []Run {
	if v.Unrestricted() {
		return runs
	}
	out := make([]Run, 0, len(runs))
	for _, r := range runs {
		if v.AllowsBackupID(r.MachineID, r.BackupID) {
			out = append(out, r)
		}
	}
	return out
}

func filterAlertsForViewer(alerts []Alert, v Viewer) []Alert {
	if v.Unrestricted() {
		return alerts
	}
	out := make([]Alert, 0, len(alerts))
	for _, a := range alerts {
		if v.AllowsBackupID(a.MachineID, a.BackupID) {
			out = append(out, a)
		}
	}
	return out
}

func filterCasesForViewer(cases []AlertCase, v Viewer) []AlertCase {
	if v.Unrestricted() {
		return cases
	}
	out := make([]AlertCase, 0, len(cases))
	for _, c := range cases {
		if v.AllowsBackupID(c.MachineID, c.BackupID) {
			out = append(out, c)
		}
	}
	return out
}

func filterEventsForViewer(events []Event, v Viewer) []Event {
	if v.Unrestricted() {
		return events
	}
	out := make([]Event, 0, len(events))
	for _, e := range events {
		if e.MachineID != "" && v.AllowsMachineEvents(e.MachineID) {
			out = append(out, e)
		}
	}
	return out
}

func filterJobsForViewer(jobs []JobOption, machineID string, v Viewer) []JobOption {
	if v.Unrestricted() {
		return jobs
	}
	out := make([]JobOption, 0, len(jobs))
	for _, j := range jobs {
		if v.AllowsBackupID(machineID, j.BackupID) {
			out = append(out, j)
		}
	}
	return out
}

func filterStateByViewer(state map[string]int64, v Viewer) map[string]int64 {
	if v.Unrestricted() {
		return state
	}
	out := map[string]int64{}
	for key, value := range state {
		for i := 0; i < len(key); i++ {
			if key[i] == 0 {
				if v.AllowsBackupID(key[:i], key[i+1:]) {
					out[key] = value
				}
				break
			}
		}
	}
	return out
}

func (s *Server) visibleMachines(ctx context.Context, viewer Viewer) (machines []Machine, allowed map[string]bool, ids []string, err error) {
	all, err := s.store.ListMachines(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	machines = filterMachinesForViewer(all, viewer)
	if viewer.Unrestricted() {
		return machines, nil, nil, nil
	}
	allowed = machineIDSet(machines)
	return machines, allowed, machineIDsFromSet(allowed), nil
}

func viewerNeedsBackupFilter(ids []string, viewer Viewer) bool {
	if viewer.All {
		return false
	}
	for _, id := range ids {
		if !viewer.FullMachineIDs[id] {
			return true
		}
	}
	return false
}

// viewerFleetTotals returns fleet totals scoped to the viewer's machine and
// backup grants. Backup-only grants avoid counting hidden backups on a machine.
func (s *Server) viewerFleetTotals(ctx context.Context, viewer Viewer, ids []string) (jobs, runs, overdue int, source, storage, uploaded int64, err error) {
	if viewer.Unrestricted() {
		return s.store.FleetTotals(ctx, nil)
	}
	if len(ids) == 0 {
		return 0, 0, 0, 0, 0, 0, nil
	}
	if !viewerNeedsBackupFilter(ids, viewer) {
		return s.store.FleetTotals(ctx, ids)
	}
	allRuns, err := s.store.ListAllRuns(ctx, RunFilter{MachineIDs: ids})
	if err != nil {
		return 0, 0, 0, 0, 0, 0, err
	}
	allRuns = filterRunsForViewer(allRuns, viewer)
	type latest struct {
		source, storage int64
		at              time.Time
	}
	latestByJob := map[string]latest{}
	for _, r := range allRuns {
		runs++
		uploaded += r.UploadedBytes
		key := r.MachineID + "\x00" + r.BackupID
		if cur, ok := latestByJob[key]; !ok || !r.StartedAt.Before(cur.at) {
			latestByJob[key] = latest{source: r.BytesTotal, storage: r.StorageBytes, at: r.StartedAt}
		}
	}
	jobs = len(latestByJob)
	for _, v := range latestByJob {
		source += v.source
		storage += v.storage
	}
	alerts, err := s.store.ListAlerts(ctx, AlertFilter{Limit: 500})
	if err != nil {
		return 0, 0, 0, 0, 0, 0, err
	}
	for _, a := range alerts {
		if (a.Kind == "backup_overdue" || a.Kind == "restore_test_overdue") && a.Status != AlertResolved && viewer.AllowsBackupID(a.MachineID, a.BackupID) {
			overdue++
		}
	}
	return jobs, runs, overdue, source, storage, uploaded, nil
}

func (s *Server) scopedRunSummary(ctx context.Context, viewer Viewer, now time.Time, ids []string) (RunSummary, error) {
	if viewer.Unrestricted() {
		return s.store.RunSummary(ctx, now)
	}
	var out RunSummary
	if len(ids) == 0 {
		return out, nil
	}
	if !viewerNeedsBackupFilter(ids, viewer) {
		return s.store.RunSummaryForMachines(ctx, now, ids)
	}
	runs, err := s.store.ListAllRuns(ctx, RunFilter{MachineIDs: ids})
	if err != nil {
		return out, err
	}
	runs = filterRunsForViewer(runs, viewer)
	cutoff := now.Add(-24 * time.Hour)
	for _, run := range runs {
		if run.Status == RunRunning {
			out.Running++
		}
		if run.StartedAt.After(cutoff) {
			out.Last24h++
			if run.Status == RunSuccess {
				out.Success24h++
			} else if run.Status == RunFailed || run.Status == RunInterrupted {
				out.Failed24h++
			}
		}
	}
	return out, nil
}

// scopedMetrics computes the same charts while limiting runs to the viewer's
// machines. It only filters raw runs after loading; aggregation is identical.
func (s *Server) scopedMetrics(ctx context.Context, viewer Viewer, days int, now time.Time) (metricsView, error) {
	if viewer.Unrestricted() {
		return s.dashboardMetrics(ctx, days, now)
	}
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))
	runs, err := s.store.RunsSince(ctx, start)
	if err != nil {
		return metricsView{}, err
	}
	storage, err := s.store.StorageBefore(ctx, start)
	if err != nil {
		return metricsView{}, err
	}
	versions, err := s.store.VersionsBefore(ctx, start)
	if err != nil {
		return metricsView{}, err
	}
	// Build the allowed machine set from grants + group membership, not only
	// machines returned by one list page.
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		return metricsView{}, err
	}
	allowed := machineIDSet(filterMachinesForViewer(machines, viewer))
	runs = filterRunsByMachineSet(runs, allowed)
	runs = filterRunsForViewer(runs, viewer)
	return buildMetrics(runs, filterStateByViewer(storage, viewer), filterStateByViewer(versions, viewer), days, now), nil
}

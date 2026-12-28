package console

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type chartBar struct {
	X, Y, W, H int
	Label      string
	Value      int64
	Display    string
	Title      string
	Class      string
}

type chartPoint struct {
	X, Y    int
	Label   string
	Value   int64
	Display string
	Title   string
	Class   string
}

type chartSeries struct {
	Name    string
	Class   string
	Points  string
	Markers []chartPoint
}

type chartSpec struct {
	Key      string
	Kind     string // bar, line, area or outcomes
	Title    string
	Subtitle string
	Summary  string
	Bars     []chartBar
	Points   []chartPoint
	Line     string
	Area     string
	Series   []chartSeries
	HasData  bool
	Legend   bool
}

type metricsView struct {
	Days          int
	DaysLabel     string
	SuccessRate   int
	Success       int
	Warning       int
	Failed        int
	Total         int
	StorageBars   []chartBar
	UploadBars    []chartBar
	OutcomeChart  chartSpec
	Charts        []chartSpec
	TotalStorage  int64
	TotalUploaded int64
	Last24Runs    int
	Last24Failed  int
}

type dayMetric struct {
	Day         time.Time
	Runs        int
	Success     int
	Warning     int
	Failed      int
	Duration    time.Duration
	SourceBytes int64
	Files       int64
	Uploaded    int64
	Storage     int64
	Versions    int64
}

// RunsSince loads every run needed for charts without loading log blobs.
func (s *Store) RunsSince(ctx context.Context, since time.Time) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx, runSelectList+` WHERE r.started_at >= ? ORDER BY r.started_at ASC, r.created_at ASC`, nowText(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) StorageBefore(ctx context.Context, before time.Time) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.machine_id, r.backup_id, r.storage_bytes FROM runs r
		WHERE r.storage_bytes > 0 AND r.started_at < ? AND r.started_at = (SELECT MAX(r2.started_at) FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id AND r2.storage_bytes > 0 AND r2.started_at < ?)`, nowText(before), nowText(before))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var machine, backup string
		var size int64
		if err := rows.Scan(&machine, &backup, &size); err != nil {
			return nil, err
		}
		out[machine+"\x00"+backup] = size
	}
	return out, rows.Err()
}

func (s *Store) VersionsBefore(ctx context.Context, before time.Time) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.machine_id, r.backup_id, r.available_count FROM runs r
		WHERE r.available_count > 0 AND r.started_at < ? AND r.started_at = (SELECT MAX(r2.started_at) FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id AND r2.available_count > 0 AND r2.started_at < ?)`, nowText(before), nowText(before))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var machine, backup string
		var count int64
		if err := rows.Scan(&machine, &backup, &count); err != nil {
			return nil, err
		}
		out[machine+"\x00"+backup] = count
	}
	return out, rows.Err()
}

func buildMetrics(runs []Run, priorStorage, priorVersions map[string]int64, days int, now time.Time) metricsView {
	if days != 7 && days != 14 && days != 30 && days != 90 {
		days = 30
	}
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))
	dayList := make([]dayMetric, days)
	index := map[string]int{}
	for i := range dayList {
		d := start.AddDate(0, 0, i)
		dayList[i].Day = d
		index[d.Format("2006-01-02")] = i
	}

	for _, r := range runs {
		di, ok := index[r.StartedAt.UTC().Format("2006-01-02")]
		if !ok {
			continue
		}
		if r.Status == RunRunning {
			continue
		}
		day := &dayList[di]
		day.Runs++
		switch r.Status {
		case RunSuccess:
			day.Success++
		case RunWarning:
			day.Warning++
		case RunFailed, RunInterrupted:
			day.Failed++
		}
		day.Duration += r.Duration()
		day.SourceBytes += r.BytesTotal
		day.Files += r.FilesTotal
		day.Uploaded += r.UploadedBytes
	}
	// Storage and available versions are latest-per-job values carried forward,
	// not sums of every historical run.
	for i := range dayList {
		end := dayList[i].Day.Add(24 * time.Hour)
		storageCarry := map[string]int64{}
		versionCarry := map[string]int64{}
		for k, v := range priorStorage {
			storageCarry[k] = v
		}
		for k, v := range priorVersions {
			versionCarry[k] = v
		}
		for _, r := range runs {
			if !r.StartedAt.Before(end) {
				break
			}
			key := r.MachineID + "\x00" + r.BackupID
			if r.StorageBytes > 0 {
				storageCarry[key] = r.StorageBytes
			}
			if r.AvailableCount > 0 {
				versionCarry[key] = r.AvailableCount
			}
		}
		var storageSum, versionSum int64
		for _, v := range storageCarry {
			storageSum += v
		}
		for _, v := range versionCarry {
			versionSum += v
		}
		dayList[i].Storage = storageSum
		dayList[i].Versions = versionSum
	}

	var out metricsView
	out.Days = days
	out.DaysLabel = map[int]string{7: "7 days", 14: "14 days", 30: "30 days", 90: "90 days"}[days]
	cutoff := now.Add(-24 * time.Hour)
	for _, d := range dayList {
		out.Total += d.Runs
		out.Success += d.Success
		out.Warning += d.Warning
		out.Failed += d.Failed
		out.TotalUploaded += d.Uploaded
	}
	for _, r := range runs {
		if r.StartedAt.After(cutoff) {
			out.Last24Runs++
			if r.Status == RunFailed || r.Status == RunInterrupted {
				out.Last24Failed++
			}
		}
	}
	if out.Total > 0 {
		out.SuccessRate = int(float64(out.Success)*100/float64(out.Total) + 0.5)
	}
	out.TotalStorage = dayList[len(dayList)-1].Storage

	labels := make([]string, days)
	for i, d := range dayList {
		labels[i] = d.Day.Format("2 Jan")
	}
	values := func(fn func(dayMetric) int64) []int64 {
		out := make([]int64, len(dayList))
		for i, d := range dayList {
			out[i] = fn(d)
		}
		return out
	}
	allValid := make([]bool, days)
	for i := range allValid {
		allValid[i] = true
	}

	out.StorageBars = scaledBars(values(func(d dayMetric) int64 { return d.Storage }), labels, 0, func(v int64) string { return bytesFmt(v) })
	out.UploadBars = scaledBars(values(func(d dayMetric) int64 { return d.Uploaded }), labels, 0, func(v int64) string { return bytesFmt(v) })

	var totalDuration time.Duration
	var activeDays int
	var avgDurationSum time.Duration
	for _, d := range dayList {
		totalDuration += d.Duration
		if d.Runs > 0 {
			avgDurationSum += d.Duration / time.Duration(d.Runs)
			activeDays++
		}
	}
	avgDuration := time.Duration(0)
	if activeDays > 0 {
		avgDuration = avgDurationSum / time.Duration(activeDays)
	}

	// Outcomes are stacked semantic bars (success/warning/failed). Single-series
	// bar charts stay blue; outcome bars have no blue outline on hover/focus.
	out.OutcomeChart = chartSpec{
		Key: "outcomes", Kind: "outcomes", Title: "Backup outcomes", Subtitle: "Completed runs by result for each day; hover a segment for its count",
		Summary: pluralCount(out.Total, "run"), Bars: outcomeBars(dayList, labels), HasData: out.Total > 0, Legend: true,
	}

	rateVals := values(func(d dayMetric) int64 {
		if d.Runs == 0 {
			return 0
		}
		return int64(float64(d.Success)*100/float64(d.Runs) + 0.5)
	})
	rateValid := make([]bool, days)
	avgDurVals := values(func(d dayMetric) int64 {
		if d.Runs == 0 {
			return 0
		}
		return int64((d.Duration / time.Duration(d.Runs)) / time.Second)
	})
	for i, d := range dayList {
		rateValid[i] = d.Runs > 0
	}

	line, points, _ := linePoints(rateVals, rateValid, labels, 100, func(v int64) string { return fmt.Sprintf("%d%%", v) })
	rateChart := chartSpec{
		Key: "success-rate", Kind: "line", Title: "Success rate", Subtitle: "Clean successes divided by completed runs",
		Summary: fmt.Sprintf("%d%% overall", out.SuccessRate), HasData: out.Total > 0,
		Points: points, Line: line,
	}

	line, points, area := linePoints(values(func(d dayMetric) int64 { return d.Storage }), allValid, labels, 0, func(v int64) string { return bytesFmt(v) })
	storageChart := chartSpec{
		Key: "storage", Kind: "area", Title: "Destination storage", Subtitle: "Latest reported size per job, carried forward",
		Summary: bytesFmt(out.TotalStorage), HasData: out.TotalStorage > 0,
		Points: points, Line: line, Area: area,
	}

	runVals := values(func(d dayMetric) int64 { return int64(d.Runs) })
	runChart := chartSpec{
		Key: "runs", Kind: "bar", Title: "Backups per day", Subtitle: "Completed runs reported each day",
		Summary: pluralCount(out.Total, "run"), HasData: out.Total > 0,
		Bars: scaledBars(runVals, labels, 0, func(v int64) string { return pluralCount(int(v), "run") }),
	}
	uploadedChart := chartSpec{
		Key: "uploaded", Kind: "bar", Title: "Uploaded data", Subtitle: "Bytes sent to backup destinations",
		Summary: bytesFmt(out.TotalUploaded), HasData: out.TotalUploaded > 0,
		Bars: scaledBars(values(func(d dayMetric) int64 { return d.Uploaded }), labels, 0, func(v int64) string { return bytesFmt(v) }),
	}

	line, points, _ = linePoints(values(func(d dayMetric) int64 { return int64(d.Duration / time.Second) }), allValid, labels, 0, func(v int64) string {
		return durationShort(time.Duration(v) * time.Second)
	})
	durationChart := chartSpec{
		Key: "duration", Kind: "line", Title: "Backup time", Subtitle: "Total duration of completed runs each day",
		Summary: durationShort(totalDuration), HasData: totalDuration > 0,
		Points: points, Line: line,
	}

	line, points, _ = linePoints(avgDurVals, rateValid, labels, 0, func(v int64) string {
		return durationShort(time.Duration(v) * time.Second)
	})
	avgDurationChart := chartSpec{
		Key: "average-duration", Kind: "line", Title: "Average backup time", Subtitle: "Mean duration of backups that ran that day",
		Summary: durationShort(avgDuration), HasData: activeDays > 0,
		Points: points, Line: line,
	}

	sourceVals := values(func(d dayMetric) int64 { return d.SourceBytes })
	sourceChart := chartSpec{
		Key: "source", Kind: "bar", Title: "Source data", Subtitle: "Source size reported by completed runs",
		Summary: bytesFmt(sumInt64(sourceVals)), HasData: anyNonZero(sourceVals),
		Bars: scaledBars(sourceVals, labels, 0, func(v int64) string { return bytesFmt(v) }),
	}

	fileVals := values(func(d dayMetric) int64 { return d.Files })
	fileChart := chartSpec{
		Key: "files", Kind: "bar", Title: "Files processed", Subtitle: "Source file count reported by completed runs",
		Summary: fmt.Sprintf("%d files", sumInt64(fileVals)), HasData: anyNonZero(fileVals),
		Bars: scaledBars(fileVals, labels, 0, func(v int64) string { return fmt.Sprintf("%d files", v) }),
	}

	line, points, area = linePoints(values(func(d dayMetric) int64 { return d.Versions }), allValid, labels, 0, func(v int64) string {
		return fmt.Sprintf("%d versions", v)
	})
	versionChart := chartSpec{
		Key: "versions", Kind: "area", Title: "Available versions", Subtitle: "Latest reported restore points per job, carried forward",
		Summary: fmt.Sprintf("%d versions", dayList[len(dayList)-1].Versions), HasData: dayList[len(dayList)-1].Versions > 0,
		Points: points, Line: line, Area: area,
	}

	out.Charts = []chartSpec{runChart, rateChart, uploadedChart, storageChart, durationChart, avgDurationChart, sourceChart, fileChart, versionChart}
	return out
}

func sumInt64(v []int64) int64 {
	var total int64
	for _, n := range v {
		total += n
	}
	return total
}

func anyNonZero(v []int64) bool {
	for _, n := range v {
		if n != 0 {
			return true
		}
	}
	return false
}

const (
	chartW      = 360
	chartLeft   = 6
	chartBottom = 80
	chartHeight = 74
)

func outcomeBars(dayList []dayMetric, labels []string) []chartBar {
	if len(dayList) == 0 {
		return nil
	}
	var maxRuns int64
	for _, d := range dayList {
		if n := int64(d.Runs); n > maxRuns {
			maxRuns = n
		}
	}
	slot := float64(chartW-chartLeft*2) / float64(len(dayList))
	barW := int(slot * 0.72)
	if barW < 2 {
		barW = 2
	}
	bars := make([]chartBar, 0, len(dayList)*3)
	for i, d := range dayList {
		x := chartLeft + int(float64(i)*slot)
		label := labels[i]
		base := chartBottom
		segments := []struct {
			count int
			class string
			word  string
		}{
			{d.Success, "seg-success", "success"},
			{d.Warning, "seg-warning", "warning"},
			{d.Failed, "seg-failed", "failed"},
		}
		for _, s := range segments {
			h := 0
			if maxRuns > 0 && s.count > 0 {
				h = int(float64(s.count) / float64(maxRuns) * chartHeight)
				if h < 1 {
					h = 1
				}
			}
			if h == 0 {
				continue
			}
			base -= h
			display := pluralCount(s.count, s.word)
			bars = append(bars, chartBar{
				X: x, Y: base, W: barW, H: h, Label: label, Value: int64(s.count),
				Display: display, Title: fmt.Sprintf("%s: %d success, %d warnings, %d failed", label, d.Success, d.Warning, d.Failed),
				Class: s.class,
			})
		}
	}
	return bars
}

func scaledBars(values []int64, labels []string, fixedMax int64, format func(int64) string) []chartBar {
	if len(values) == 0 {
		return nil
	}
	var maxVal int64
	for _, v := range values {
		if v > maxVal {
			maxVal = v
		}
	}
	if fixedMax > 0 {
		maxVal = fixedMax
	}
	slot := float64(chartW-chartLeft*2) / float64(len(values))
	barW := int(slot * 0.72)
	if barW < 2 {
		barW = 2
	}
	bars := make([]chartBar, len(values))
	for i, v := range values {
		x := chartLeft + int(float64(i)*slot)
		h := 0
		if maxVal > 0 && v > 0 {
			h = int(float64(v) / float64(maxVal) * chartHeight)
			if h < 1 {
				h = 1
			}
		}
		display := format(v)
		bars[i] = chartBar{
			X: x, Y: chartBottom - h, W: barW, H: h, Label: labels[i], Value: v,
			Display: display, Title: labels[i] + ": " + display, Class: "bar-primary",
		}
	}
	return bars
}

func linePoints(values []int64, valid []bool, labels []string, fixedMax int64, format func(int64) string) (line string, points []chartPoint, area string) {
	if len(values) == 0 {
		return "", nil, ""
	}
	var maxVal int64
	for _, v := range values {
		if v > maxVal {
			maxVal = v
		}
	}
	if fixedMax > 0 {
		maxVal = fixedMax
	}
	slot := float64(chartW-chartLeft*2) / float64(len(values))
	coords := make([]string, 0, len(values))
	for i, v := range values {
		if i < len(valid) && !valid[i] {
			continue
		}
		x := chartLeft + int((float64(i)+0.5)*slot)
		h := 0
		if maxVal > 0 && v > 0 {
			h = int(float64(v) / float64(maxVal) * chartHeight)
			if h < 1 {
				h = 1
			}
		}
		y := chartBottom - h
		display := format(v)
		points = append(points, chartPoint{X: x, Y: y, Label: labels[i], Value: v, Display: display, Title: labels[i] + ": " + display, Class: "point-primary"})
		coords = append(coords, fmt.Sprintf("%d,%d", x, y))
	}
	if len(coords) == 0 {
		return "", nil, ""
	}
	line = strings.Join(coords, " ")
	if len(points) > 1 {
		area = fmt.Sprintf("M %d %d L %s L %d %d Z", points[0].X, chartBottom, strings.ReplaceAll(line, " ", " L "), points[len(points)-1].X, chartBottom)
	}
	return line, points, area
}

func (s *Store) RunsSinceMachine(ctx context.Context, machineID string, since time.Time) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx, runSelectList+` WHERE r.machine_id = ? AND r.started_at >= ? ORDER BY r.started_at ASC, r.created_at ASC`, machineID, nowText(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) StateBeforeMachine(ctx context.Context, machineID string, before time.Time) (storage, versions map[string]int64, err error) {
	storage, err = s.machineStateBefore(ctx, machineID, before, "storage_bytes")
	if err != nil {
		return nil, nil, err
	}
	versions, err = s.machineStateBefore(ctx, machineID, before, "available_count")
	return storage, versions, err
}

func (s *Store) machineStateBefore(ctx context.Context, machineID string, before time.Time, column string) (map[string]int64, error) {
	q := `SELECT r.backup_id, r.` + column + ` FROM runs r
		WHERE r.machine_id = ? AND r.` + column + ` > 0 AND r.started_at < ? AND r.started_at = (
			SELECT MAX(r2.started_at) FROM runs r2 WHERE r2.machine_id = r.machine_id AND r2.backup_id = r.backup_id AND r2.` + column + ` > 0 AND r2.started_at < ?)`
	rows, err := s.db.QueryContext(ctx, q, machineID, nowText(before), nowText(before))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var backup string
		var value int64
		if err := rows.Scan(&backup, &value); err != nil {
			return nil, err
		}
		out[machineID+"\x00"+backup] = value
	}
	return out, rows.Err()
}

func (s *Server) machineMetrics(ctx context.Context, machineID string, days int, now time.Time, viewer Viewer) (metricsView, error) {
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))
	runs, err := s.store.RunsSinceMachine(ctx, machineID, start)
	if err != nil {
		return metricsView{}, err
	}
	storage, versions, err := s.store.StateBeforeMachine(ctx, machineID, start)
	if err != nil {
		return metricsView{}, err
	}
	runs = filterRunsForViewer(runs, viewer)
	return buildMetrics(runs, filterStateByViewer(storage, viewer), filterStateByViewer(versions, viewer), days, now), nil
}

func (s *Store) RunsSinceJob(ctx context.Context, machineID, backupID string, since time.Time) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx, runSelectList+` WHERE r.machine_id = ? AND r.backup_id = ? AND r.started_at >= ? ORDER BY r.started_at ASC, r.created_at ASC`, machineID, backupID, nowText(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) jobStateBefore(ctx context.Context, machineID, backupID string, before time.Time, column string) (map[string]int64, error) {
	q := `SELECT COALESCE(r.` + column + `, 0) FROM runs r
		WHERE r.machine_id = ? AND r.backup_id = ? AND r.` + column + ` > 0 AND r.started_at < ?
		ORDER BY r.started_at DESC, r.created_at DESC LIMIT 1`
	var value int64
	err := s.db.QueryRowContext(ctx, q, machineID, backupID, nowText(before)).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]int64{}, nil
	}
	if err != nil {
		return nil, err
	}
	return map[string]int64{machineID + "\x00" + backupID: value}, nil
}

func (s *Server) jobMetrics(ctx context.Context, machineID, backupID string, days int, now time.Time) (metricsView, error) {
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))
	runs, err := s.store.RunsSinceJob(ctx, machineID, backupID, start)
	if err != nil {
		return metricsView{}, err
	}
	storage, err := s.store.jobStateBefore(ctx, machineID, backupID, start, "storage_bytes")
	if err != nil {
		return metricsView{}, err
	}
	versions, err := s.store.jobStateBefore(ctx, machineID, backupID, start, "available_count")
	if err != nil {
		return metricsView{}, err
	}
	return buildMetrics(runs, storage, versions, days, now), nil
}

func (s *Server) dashboardMetrics(ctx context.Context, days int, now time.Time) (metricsView, error) {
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
	return buildMetrics(runs, storage, versions, days, now), nil
}

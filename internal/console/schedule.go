package console

import (
	"errors"
	"strings"
	"time"
)

var weekdayNames = map[string]time.Weekday{
	"sun": time.Sunday, "sunday": time.Sunday,
	"mon": time.Monday, "monday": time.Monday,
	"tue": time.Tuesday, "tues": time.Tuesday, "tuesday": time.Tuesday,
	"wed": time.Wednesday, "wednesday": time.Wednesday,
	"thu": time.Thursday, "thur": time.Thursday, "thurs": time.Thursday, "thursday": time.Thursday,
	"fri": time.Friday, "friday": time.Friday,
	"sat": time.Saturday, "saturday": time.Saturday,
}

var weekdayOrder = []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday, time.Saturday, time.Sunday}

func weekdayShort(d time.Weekday) string {
	switch d {
	case time.Monday:
		return "Mon"
	case time.Tuesday:
		return "Tue"
	case time.Wednesday:
		return "Wed"
	case time.Thursday:
		return "Thu"
	case time.Friday:
		return "Fri"
	case time.Saturday:
		return "Sat"
	default:
		return "Sun"
	}
}

// normalizeScheduleDays accepts comma/space separated weekday names or short
// names and returns a canonical comma-separated list in weekday order.
func normalizeScheduleDays(raw string) (string, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';' || r == '\n'
	})
	seen := map[time.Weekday]bool{}
	for _, f := range fields {
		d, ok := weekdayNames[strings.ToLower(strings.TrimSpace(f))]
		if !ok {
			return "", errors.New("invalid weekday")
		}
		seen[d] = true
	}
	if len(seen) == 0 {
		return "", nil
	}
	var parts []string
	for _, d := range weekdayOrder {
		if seen[d] {
			parts = append(parts, weekdayShort(d))
		}
	}
	return strings.Join(parts, ","), nil
}

func scheduleDayAllowed(days string, day time.Weekday) bool {
	if strings.TrimSpace(days) == "" {
		return true
	}
	for _, part := range strings.Split(days, ",") {
		if wd, ok := weekdayNames[strings.ToLower(strings.TrimSpace(part))]; ok && wd == day {
			return true
		}
	}
	return false
}

// nextScheduledRun returns the first allowed weekday/time strictly after the
// given moment. Times are interpreted in UTC.
func nextScheduledRun(after time.Time, timeOfDay, days string) (time.Time, bool) {
	t, err := time.Parse("15:04", strings.TrimSpace(timeOfDay))
	if err != nil {
		return time.Time{}, false
	}
	base := after.UTC()
	for offset := 0; offset < 15; offset++ {
		day := time.Date(base.Year(), base.Month(), base.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, offset)
		if !scheduleDayAllowed(days, day.Weekday()) {
			continue
		}
		candidate := day.Add(time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute)
		if candidate.After(base) {
			return candidate, true
		}
	}
	return time.Time{}, false
}

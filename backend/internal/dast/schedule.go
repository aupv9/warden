package dast

import (
	"errors"
	"slices"
	"time"
	// The image is built from scratch: without this it knows no zone but UTC,
	// and every schedule and approval window would be refused.
	_ "time/tzdata"
)

var ErrSchedule = errors.New("a schedule needs ISO weekdays (1-7), a time (HH:MM) and an IANA time zone")

const maxTimezone = 64

// ValidTimezone: an IANA name this server knows. "" and "Local" would mean
// whatever zone the process runs in.
func ValidTimezone(tz string) bool {
	if tz == "" || tz == "Local" || len(tz) > maxTimezone {
		return false
	}
	_, err := time.LoadLocation(tz)
	return err == nil
}

// NextRun is the first time after `after` at which a schedule is due: on one of
// weekdays (ISO, 1 Monday), at timeOfDay ("22:30") on the wall clock of tz. A
// time that daylight saving skips runs when the clock has jumped; one it
// repeats runs the first time only, so every chosen day has exactly one run.
// The result is in UTC.
func NextRun(weekdays []int, timeOfDay, tz string, after time.Time) (time.Time, error) {
	m, ok := clock(timeOfDay)
	if !ok || len(weekdays) == 0 || !ValidTimezone(tz) {
		return time.Time{}, ErrSchedule
	}
	for i, d := range weekdays {
		if d < 1 || d > 7 || slices.Contains(weekdays[:i], d) {
			return time.Time{}, ErrSchedule
		}
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return time.Time{}, ErrSchedule
	}
	y, mon, day := after.In(loc).Date()
	// The day before is looked at too: a skipped time can fall after midnight.
	for i := -1; i <= 8; i++ {
		date := time.Date(y, mon, day+i, 0, 0, 0, 0, time.UTC)
		if !slices.Contains(weekdays, (int(date.Weekday())+6)%7+1) {
			continue
		}
		if t := wallClock(date, m, loc); t.After(after) {
			return t.UTC(), nil
		}
	}
	return time.Time{}, ErrSchedule // unreachable: eight days hold every weekday
}

// wallClock is when loc's clock shows minute m of date. time.Date leaves open
// which of two readings it returns around a change of offset; this doesn't.
func wallClock(date time.Time, m int, loc *time.Location) time.Time {
	want := time.Date(date.Year(), date.Month(), date.Day(), m/60, m%60, 0, 0, time.UTC)
	shows := func(t time.Time) bool {
		t = t.In(loc)
		_, off := t.Zone()
		return t.Unix()+int64(off) == want.Unix()
	}
	t := time.Date(date.Year(), date.Month(), date.Day(), m/60, m%60, 0, 0, loc)
	start, end := t.ZoneBounds()
	if shows(t) {
		if !start.IsZero() {
			_, before := start.Add(-time.Second).Zone()
			if e := time.Unix(want.Unix()-int64(before), 0); e.Before(start) && shows(e) {
				return e
			}
		}
		return t
	}
	// Skipped: the change of offset is the bound next to t.
	if start.IsZero() || !end.IsZero() && end.Sub(t) < t.Sub(start) {
		return end
	}
	return start
}

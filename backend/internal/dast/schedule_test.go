package dast

import (
	"slices"
	"testing"
	"time"
)

func TestNextRun(t *testing.T) {
	every := []int{1, 2, 3, 4, 5, 6, 7}
	for _, c := range []struct {
		name  string
		days  []int
		at    string
		tz    string
		after string
		want  string
	}{
		{"later today", every, "22:30", "UTC", "2026-06-01T10:00:00Z", "2026-06-01T22:30:00Z"},
		{"exactly now is not after", every, "22:30", "UTC", "2026-06-01T22:30:00Z", "2026-06-02T22:30:00Z"},
		{"one weekday, just missed", []int{1}, "10:00", "UTC", "2026-06-01T10:00:01Z", "2026-06-08T10:00:00Z"},
		{"sunday is 7", []int{7}, "00:00", "UTC", "2026-06-01T10:00:00Z", "2026-06-07T00:00:00Z"},
		// 02:00 on Tuesday in Hanoi is still Monday in UTC.
		{"the zone's weekday", []int{2}, "02:00", "Asia/Ho_Chi_Minh", "2026-06-01T10:00:00Z", "2026-06-01T19:00:00Z"},
		{"west of UTC", []int{1}, "23:00", "America/Los_Angeles", "2026-06-02T01:00:00Z", "2026-06-02T06:00:00Z"},
		// New York: 02:00 -> 03:00 on 2026-03-08, 02:00 -> 01:00 on 2026-11-01.
		{"offset before the change", every, "12:00", "America/New_York", "2026-03-07T00:00:00Z", "2026-03-07T17:00:00Z"},
		{"offset after the change", every, "12:00", "America/New_York", "2026-03-08T00:00:00Z", "2026-03-08T16:00:00Z"},
		{"skipped time runs at the jump", every, "02:30", "America/New_York", "2026-03-07T12:00:00Z", "2026-03-08T07:00:00Z"},
		{"and once", every, "02:30", "America/New_York", "2026-03-08T07:00:00Z", "2026-03-09T06:30:00Z"},
		{"repeated time runs the first time", every, "01:30", "America/New_York", "2026-10-31T12:00:00Z", "2026-11-01T05:30:00Z"},
		{"and once, repeated", every, "01:30", "America/New_York", "2026-11-01T05:30:00Z", "2026-11-02T06:30:00Z"},
		{"half-hour change", every, "02:15", "Australia/Lord_Howe", "2026-10-03T12:00:00Z", "2026-10-03T15:30:00Z"},
		// Nuuk skips 23:00-24:00 on a Saturday: the jump lands on Sunday.
		{"jump over midnight", []int{6}, "23:30", "America/Nuuk", "2026-03-28T12:00:00Z", "2026-03-29T01:00:00Z"},
		{"jump over midnight, once", []int{6}, "23:30", "America/Nuuk", "2026-03-29T01:00:00Z", "2026-04-05T00:30:00Z"},
		{"leap day", []int{2}, "09:00", "UTC", "2028-02-28T10:00:00Z", "2028-02-29T09:00:00Z"},
	} {
		after, err := time.Parse(time.RFC3339, c.after)
		if err != nil {
			t.Fatal(err)
		}
		got, err := NextRun(c.days, c.at, c.tz, after)
		if err != nil || got.Format(time.RFC3339) != c.want || got.Location() != time.UTC {
			t.Errorf("%s: got %v %v, want %s", c.name, got, err, c.want)
		}
	}
}

func TestNextRunRefuses(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		days []int
		at   string
		tz   string
	}{
		{nil, "10:00", "UTC"}, {[]int{0}, "10:00", "UTC"}, {[]int{8}, "10:00", "UTC"}, {[]int{1, 1}, "10:00", "UTC"},
		{[]int{1}, "24:00", "UTC"}, {[]int{1}, "9:00", "UTC"}, {[]int{1}, "", "UTC"}, {[]int{1}, "10:00:00", "UTC"},
		{[]int{1}, "10:00", ""}, {[]int{1}, "10:00", "Local"}, {[]int{1}, "10:00", "Mars/Olympus"},
		{[]int{1}, "10:00", "../../etc/passwd"}, {[]int{1}, "10:00", "/etc/localtime"},
	} {
		if got, err := NextRun(c.days, c.at, c.tz, now); err == nil {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// Every run is in the future, at most a week and a day of clock changes away,
// on a chosen day at the chosen time (or right after a jump), and following a
// schedule visits every chosen day once.
func FuzzNextRun(f *testing.F) {
	zones := []string{"UTC", "America/New_York", "Europe/Berlin", "Asia/Ho_Chi_Minh", "Australia/Lord_Howe", "America/Nuuk",
		"Pacific/Auckland", "Africa/Casablanca", "Asia/Kathmandu", "America/St_Johns"}
	f.Add(uint8(127), uint16(150), uint8(1), int64(1_772_900_000))
	f.Add(uint8(32), uint16(1410), uint8(5), int64(1_774_700_000))
	f.Fuzz(func(t *testing.T, mask uint8, minute uint16, zone uint8, unix int64) {
		var days []int
		for d := 1; d <= 7; d++ {
			if mask&(1<<(d-1)) != 0 {
				days = append(days, d)
			}
		}
		if days == nil || unix < 0 || unix > 4_000_000_000 {
			return
		}
		m := int(minute) % 1440
		at := time.Date(2000, 1, 1, m/60, m%60, 0, 0, time.UTC).Format("15:04")
		loc, err := time.LoadLocation(zones[int(zone)%len(zones)])
		if err != nil {
			t.Skip(err)
		}
		after := time.Unix(unix, 0)
		seen := map[string]bool{}
		for range 2 * len(days) {
			got, err := NextRun(days, at, loc.String(), after)
			if err != nil {
				t.Fatal(err)
			}
			if !got.After(after) || got.Sub(after) > 8*24*time.Hour {
				t.Fatalf("%v is not the next run after %v", got, after)
			}
			local := got.In(loc)
			if local.Format("15:04") == at {
				if !slices.Contains(days, (int(local.Weekday())+6)%7+1) {
					t.Fatalf("%v: not one of %v", local, days)
				}
			} else if start, _ := local.ZoneBounds(); !start.Equal(got) {
				t.Fatalf("%v: neither %s nor a clock change", local, at)
			} else if local.Hour() == 0 && local.Minute() == 0 {
				local = local.Add(-time.Second) // the jump that skipped the day before's run
			}
			if day := local.Format(time.DateOnly); seen[day] {
				t.Fatalf("two runs on %s", day)
			} else {
				seen[day] = true
			}
			after = got
		}
	})
}

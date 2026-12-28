package service

import (
	"time"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

const (
	// autoRenews is true for a client with a renewal period or a calendar day.
	autoRenews = "(coalesce(reset, 0) > 0 or coalesce(reset_day, 0) > 0 or coalesce(reset_weekday, 0) > 0)"
	// renewalsLeft is true for a client that may still be renewed automatically.
	renewalsLeft = "(coalesce(reset_max, 0) <= 0 or coalesce(reset_count, 0) < reset_max)"
)

// nextCalendarRenewal is the next midnight of that day of the month strictly after from; a
// shorter month takes its last day, so the 31st comes back the month after.
func nextCalendarRenewal(from time.Time, day int, loc *time.Location) time.Time {
	local := from.In(loc)
	on := func(month time.Month) time.Time {
		last := time.Date(local.Year(), month+1, 0, 0, 0, 0, 0, time.UTC).Day()
		return time.Date(local.Year(), month, min(day, last), 0, 0, 0, 0, loc)
	}
	if next := on(local.Month()); next.After(local) {
		return next
	}
	return on(local.Month() + 1) // time.Date carries December into the next year
}

// nextWeeklyRenewal is the start of the next such weekday (1 Monday to 7 Sunday) after from,
// by calendar date rather than 168 hours, which a clock change would move.
func nextWeeklyRenewal(from time.Time, weekday int, loc *time.Location) time.Time {
	local := from.In(loc)
	days := (min(7, weekday)%7 - int(local.Weekday()) + 7) % 7
	if days == 0 {
		days = 7
	}
	return time.Date(local.Year(), local.Month(), local.Day()+days, 0, 0, 0, 0, loc)
}

func nextRenewal(expiry int64, traffic *xray.ClientTraffic, loc *time.Location) int64 {
	switch {
	case traffic.ResetDay > 0:
		return nextCalendarRenewal(time.UnixMilli(expiry), traffic.ResetDay, loc).UnixMilli()
	case traffic.ResetWeekday > 0:
		return nextWeeklyRenewal(time.UnixMilli(expiry), traffic.ResetWeekday, loc).UnixMilli()
	}
	return expiry + int64(traffic.Reset)*86400000
}

// catchUpRenewal moves an expired cutoff forward one period at a time until it is in the
// future or the client's allowance is used up, and says how many periods that took.
func catchUpRenewal(traffic *xray.ClientTraffic, now int64, loc *time.Location) (int64, int) {
	expiry, renewals := traffic.ExpiryTime, 0
	// a cutoff set to 23:59:59 means that midnight, not one more period of a second
	if traffic.ResetDay > 0 || traffic.ResetWeekday > 0 {
		if boundary := nextRenewal(expiry, traffic, loc); boundary-expiry <= 1000 {
			expiry = boundary
		}
	}
	for expiry <= now && (traffic.ResetMax <= 0 || traffic.ResetCount+renewals < traffic.ResetMax) {
		next := nextRenewal(expiry, traffic, loc)
		if next <= expiry { // never spin while holding the traffic writer
			break
		}
		expiry = next
		renewals++
	}
	if renewals == 0 {
		return traffic.ExpiryTime, 0
	}
	return expiry, renewals
}

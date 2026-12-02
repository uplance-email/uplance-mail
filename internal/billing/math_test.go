package billing

import (
	"testing"
	"time"
)

// The withdrawal refund (§ 357a Abs. 2 BGB): paid − round(paid × daysUsed
// / daysInPeriod); without the consent to start early, everything.
func TestWertersatz(t *testing.T) {
	start := time.Date(2026, 3, 10, 9, 0, 0, 0, berlin)
	month := start.AddDate(0, 1, 0) // 31 days
	year := start.AddDate(1, 0, 0)  // 365 days
	for _, c := range []struct {
		paid       int64
		end, at    time.Time
		consent    bool
		refund     int64
		used, days int
	}{
		{1900, month, start.Add(time.Hour), true, 1900 - 61, 1, 31}, // 1900/31 = 61.29
		{1900, month, start.Add(3*24*time.Hour + time.Minute), true, 1900 - 245, 4, 31},
		{19000, year, start.Add(10 * 24 * time.Hour), true, 19000 - 521, 10, 365}, // 19000*10/365 = 520.5 → 521
		{19000, year, start.Add(10 * 24 * time.Hour), false, 19000, 10, 365},
		{1900, month, start.Add(-time.Hour), true, 1900 - 61, 1, 31}, // received "before" the start (clock skew): one day
	} {
		refund, used, days := wertersatz(c.paid, start, start, c.end, c.at, c.consent)
		if refund != c.refund || used != c.used || days != c.days {
			t.Errorf("wertersatz(%d, %v, consent %v) = %d, %d/%d; want %d, %d/%d", c.paid, c.at.Sub(start), c.consent, refund, used, days, c.refund, c.used, c.days)
		}
	}
	// Fourteen days from the day of the conclusion, to the end of that day.
	if u := withdrawalUntil(start); u.In(berlin).Format("2006-01-02 15:04") != "2026-03-24 23:59" {
		t.Errorf("until %v", u.In(berlin))
	}
}

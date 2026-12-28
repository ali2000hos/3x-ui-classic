package job

import (
	"testing"
	"time"
)

func TestMonthlyResetDue(t *testing.T) {
	for _, tc := range []struct {
		day  int
		date string
		due  bool
	}{
		{0, "2027-01-01", true}, {1, "2027-01-02", false}, {15, "2027-01-15", true},
		{31, "2027-02-28", true}, {31, "2028-02-28", false}, {31, "2028-02-29", true}, {30, "2027-01-31", false},
	} {
		now, _ := time.Parse(time.DateOnly, tc.date)
		if monthlyResetDue(tc.day, now) != tc.due {
			t.Error(tc.day, tc.date)
		}
	}
}

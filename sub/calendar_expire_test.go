package sub

import (
	"fmt"
	"testing"
	"time"
)

func TestMonthEndExpiry(t *testing.T) {
	tehran := time.FixedZone("+0330", 3*3600+1800)
	for _, tc := range []struct {
		zone  *time.Location
		at    time.Time
		early bool
	}{
		{nil, time.Date(2030, 10, 1, 0, 0, 0, 0, time.UTC), false},
		{time.UTC, time.Date(2030, 10, 1, 0, 0, 0, 0, time.UTC), true},
		{time.UTC, time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC), true},
		{time.UTC, time.Date(2030, 10, 2, 0, 0, 0, 0, time.UTC), false},
		{time.UTC, time.Date(2030, 10, 1, 12, 0, 0, 0, time.UTC), false},
		{tehran, time.Date(2030, 10, 1, 0, 0, 0, 0, tehran), true},
		{tehran, time.Date(2030, 10, 1, 0, 0, 0, 0, time.UTC), false},
	} {
		want := tc.at.Unix()
		header := fmt.Sprintf("upload=1; download=2; total=3; expire=%d", want)
		if tc.early {
			want--
		}
		if got := monthEndExpiry(header, tc.zone); got != fmt.Sprintf("upload=1; download=2; total=3; expire=%d", want) {
			t.Errorf("%v: %s", tc.at, got)
		}
	}
	if got := monthEndExpiry("expire=0", time.UTC); got != "expire=0" {
		t.Error(got)
	}
}

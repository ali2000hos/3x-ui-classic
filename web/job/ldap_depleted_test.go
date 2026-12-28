package job

import "testing"

func TestDepleted(t *testing.T) {
	for _, c := range []struct {
		used, total, expiry int64
		want                bool
	}{
		{10, 0, 0, false}, {10, 10, 0, true}, {9, 10, 0, false},
		{0, 0, 50, true}, {0, 0, 200, false}, {0, 0, -86400000, false}, // starts on first use
	} {
		if depleted(c.used, c.total, c.expiry, 100) != c.want {
			t.Error(c)
		}
	}
}

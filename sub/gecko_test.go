package sub

import "testing"

func TestGeckoSizes(t *testing.T) {
	if lo, hi, ok := geckoSizes(map[string]any{"packetSize": "512-1200"}); !ok || lo != 512 || hi != 1200 {
		t.Fatal(lo, hi, ok)
	}
	for _, bad := range []string{"", "512", "0-10", "900-100", "1-4000", "a-b"} {
		if _, _, ok := geckoSizes(map[string]any{"packetSize": bad}); ok {
			t.Error("accepted", bad)
		}
	}
}

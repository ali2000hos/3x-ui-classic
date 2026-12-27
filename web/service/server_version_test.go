package service

import "testing"

func TestSupportedXrayVersion(t *testing.T) {
	for tag, want := range map[string]bool{
		"v26.12.22": true, "v26.12.23": true, "v27.1.1": true,
		"v26.12.21": false, "v26.4.25": false, "v25.12.31": false,
		"latest": false, "v26.12": false, "v26.12.22-rc1": false,
	} {
		if got := supportedXrayVersion(tag); got != want {
			t.Errorf("%s: got %v, want %v", tag, got, want)
		}
	}
}

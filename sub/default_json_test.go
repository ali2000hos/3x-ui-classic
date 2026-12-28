package sub

import (
	"encoding/json"
	"testing"
)

// The local proxy has no password, so only the device itself may reach it.
func TestJsonProfileInboundsListenOnLoopback(t *testing.T) {
	var profile struct {
		Inbounds []struct {
			Listen string `json:"listen"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(defaultJson), &profile); err != nil {
		t.Fatal(err)
	}
	if len(profile.Inbounds) == 0 {
		t.Fatal("no inbounds")
	}
	for _, inbound := range profile.Inbounds {
		if inbound.Listen != "127.0.0.1" {
			t.Errorf("listen = %q", inbound.Listen)
		}
	}
}

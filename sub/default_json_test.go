package sub

import "testing"

// The local proxy has no password; the option keeps it to the device itself.
func TestJsonProfileLocalOnly(t *testing.T) {
	for on, want := range map[bool]any{false: nil, true: "127.0.0.1"} {
		service := NewSubJsonService("", "", "", "", NewSubService(false, "-ieo"))
		service.setOptions(SubOptions{JsonLocalOnly: on})
		inbounds, _ := service.configJson["inbounds"].([]any)
		if len(inbounds) == 0 {
			t.Fatal("no inbounds")
		}
		for _, inbound := range inbounds {
			if got := inbound.(map[string]any)["listen"]; got != want {
				t.Errorf("on=%v: listen = %v", on, got)
			}
		}
	}
}

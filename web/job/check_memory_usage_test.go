package job

import "testing"

func TestMemoryAlert(t *testing.T) {
	alerted := false
	for i, step := range []struct {
		used float64
		send bool
	}{
		{70, false}, {85, true}, {90, false}, {78, false}, {82, false}, {74, false}, {81, true},
	} {
		var send bool
		if send, alerted = memoryAlert(step.used, 80, alerted); send != step.send {
			t.Error(i, step.used, send)
		}
	}
}

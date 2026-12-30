package job

import "testing"

func TestCrashRestartBacksOff(t *testing.T) {
	j := NewCheckXrayRunningJob()
	starts := []int{}
	for second := 1; second <= 300; second++ {
		if j.due(true) {
			starts = append(starts, second)
			j.due(false) // the core shows up for a moment before it exits
		}
	}
	if len(starts) < 5 || len(starts) > 10 || starts[0] != 2 {
		t.Fatal("restarts at", starts)
	}
	for range 60 {
		j.due(false)
	}
	if j.due(true) || !j.due(true) {
		t.Fatal("a healthy core that crashes must be back after two checks")
	}
}

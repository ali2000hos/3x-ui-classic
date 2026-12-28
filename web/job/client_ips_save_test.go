package job

import "testing"

// The same observations give the same stored text, so the row is not written again.
func TestEncodeClientIpsIsStable(t *testing.T) {
	a := encodeClientIps([]IPWithTimestamp{{"2.2.2.2", 5}, {"1.1.1.1", 5}, {"3.3.3.3", 1}})
	b := encodeClientIps([]IPWithTimestamp{{"1.1.1.1", 5}, {"3.3.3.3", 1}, {"2.2.2.2", 5}})
	want := `[{"ip":"3.3.3.3","timestamp":1},{"ip":"1.1.1.1","timestamp":5},{"ip":"2.2.2.2","timestamp":5}]`
	if a != want || b != want {
		t.Error(a, b)
	}
}

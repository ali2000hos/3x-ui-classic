package service

import "testing"

func TestPortZeroNeedsAUnixSocket(t *testing.T) {
	for listen, ok := range map[string]bool{"/run/a.sock": true, "@abstract": true, "": false, "0.0.0.0": false} {
		if got := checkPortZero(listen, 0) == nil; got != ok {
			t.Errorf("%q: accepted=%v", listen, got)
		}
	}
	if err := checkPortZero("", 443); err != nil {
		t.Error(err)
	}
}

package controller

import "testing"

func TestLoginNetwork(t *testing.T) {
	if a, b := loginNetwork("2001:db8:1:2::1"), loginNetwork("2001:db8:1:2:ffff::9"); a != b || a == loginNetwork("2001:db8:1:3::1") {
		t.Error("one /64 is one visitor:", a, b)
	}
	for _, ip := range []string{"192.0.2.1", "::ffff:192.0.2.1", ""} {
		if loginNetwork(ip) != ip {
			t.Error(ip, loginNetwork(ip))
		}
	}
}

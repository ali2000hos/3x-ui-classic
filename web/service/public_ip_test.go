package service

import (
	"testing"
	"time"
)

func TestPublicIPOverrideAndRefresh(t *testing.T) {
	defer func(f func(string) string) { lookupPublicIP = f }(lookupPublicIP)
	answer := "1.1.1.1"
	calls := 0
	lookupPublicIP = func(string) string { calls++; return answer }

	s := &ServerService{}
	v4, v6 := s.publicIPs(publicIPOptions{override4: "9.9.9.9", noIPv6: true})
	if v4 != "9.9.9.9" || v6 != "N/A" || calls != 0 {
		t.Fatal(v4, v6, calls)
	}
	if v4, _ = s.publicIPs(publicIPOptions{noIPv6: true}); v4 != "1.1.1.1" {
		t.Fatal(v4)
	}
	answer = "2.2.2.2"
	if v4, _ = s.publicIPs(publicIPOptions{noIPv6: true}); v4 != "1.1.1.1" || calls != 1 {
		t.Fatal("interval 0 must keep the first answer", v4, calls)
	}
	s.refreshPublicIPs(true, false)
	answer = "N/A"
	s.refreshPublicIPs(true, false)
	if v4, _ = s.publicIPs(publicIPOptions{noIPv6: true, refresh: time.Hour}); v4 != "2.2.2.2" {
		t.Fatal("a failed refresh must keep the last address", v4)
	}
}

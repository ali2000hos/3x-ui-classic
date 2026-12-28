package controller

import "testing"

func TestPublicHost(t *testing.T) {
	for _, c := range [][4]string{
		{"127.0.0.1", "s.example", "w.example", "s.example"},
		{"192.168.10.2", "s.example", "w.example", "192.168.10.2"},
		{"localhost", "", "w.example", "w.example"},
		{"::1", "", "", "::1"},
		{"203.0.113.7", "s.example", "", "203.0.113.7"},
		{"panel.example", "s.example", "", "panel.example"},
	} {
		if got := publicHost(c[0], c[1], c[2]); got != c[3] {
			t.Error(c, got)
		}
	}
}

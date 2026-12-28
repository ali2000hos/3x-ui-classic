package service

import (
	"strings"
	"testing"
)

func TestSplitMessage(t *testing.T) {
	links := strings.Repeat("vless://abcdefghij\n", 30)
	for _, part := range splitMessage("head\r\n\r\n"+links, 100) {
		if len(part) > 100 || part == "" {
			t.Error(len(part), part)
		}
	}
	if got := splitMessage("short", 100); len(got) != 1 || got[0] != "short" {
		t.Error(got)
	}
}

package sub

import (
	"net/http"
	"testing"
)

func TestSetHappHeaders(t *testing.T) {
	h := http.Header{}
	setAppHeaders(h, happHeaderNames, "sub-info-text: سلام\r\nPing-Type: tcp\nSet-Cookie: x\nTun-Mode:\n", false)
	if h.Get("Sub-Info-Text") != "سلام" || h.Get("Ping-Type") != "tcp" || len(h) != 2 {
		t.Fatal(h)
	}
	if !happAgent.MatchString("Happ/3.0") || happAgent.MatchString("v2rayNG/1.9") {
		t.Fatal("agent")
	}
}

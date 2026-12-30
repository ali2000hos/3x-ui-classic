package model

import (
	"strings"
	"testing"
)

// XMUX and the download endpoint are for clients; the listener must not get them.
func TestListenerStreamDropsClientFields(t *testing.T) {
	inbound := Inbound{StreamSettings: `{"network":"xhttp","xhttpSettings":{"path":"/a","xmux":{"maxConnections":3},"downloadSettings":{"address":"d.example"}}}`}
	got := string(inbound.GenXrayInboundConfig().StreamSettings)
	if strings.Contains(got, "xmux") || strings.Contains(got, "downloadSettings") || !strings.Contains(got, `"/a"`) {
		t.Fatal(got)
	}
	plain := `{"network":"xhttp","xhttpSettings":{"path":"/a"}}`
	if got := listenerStream(plain); got != plain {
		t.Fatal("unchanged settings were rewritten:", got)
	}
}

func TestSplitHTTPListenerExtra(t *testing.T) {
	raw := listenerStream(`{"network":"splithttp","splithttpSettings":{"path":"/listener","extra":{"downloadSettings":{"address":"down.example"},"xmux":{},"xPaddingBytes":"5-9"}}}`)
	if strings.Contains(raw, "downloadSettings") || strings.Contains(raw, "xmux") || !strings.Contains(raw, "5-9") || !strings.Contains(raw, "/listener") {
		t.Fatal(raw)
	}
}

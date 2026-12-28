package sub

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"strings"
	"testing"
)

func TestAWGExport(t *testing.T) {
	server := &amneziawg.ServerSettings{PrivateKey: "server-secret", PublicKey: "server-public", Jc: 3}
	client := &model.Client{PrivateKey: "peer-secret", AllowedIPs: []string{"10.0.0.2/32"}}
	cfg := amneziaWGConfigText(server, client, "vpn.example", 12345, "phone")
	if strings.Contains(cfg, "server-secret") || !strings.Contains(cfg, "PublicKey = server-public") || !strings.Contains(cfg, "Endpoint = vpn.example:12345") || !strings.Contains(cfg, "Jc = 3") {
		t.Fatal("invalid AWG profile")
	}
	if amneziaWGConfigText(server, client, "vpn.example", 12345, "bad\nline") != "" {
		t.Fatal("accepted invalid remark")
	}
}

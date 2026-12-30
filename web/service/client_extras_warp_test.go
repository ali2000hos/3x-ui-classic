package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestNoBulkWARPKeys(t *testing.T) {
	for _, remark := range []string{"profile:warp", " profile:wow "} {
		link := model.ClientExternalLink{Kind: model.ExternalLinkKindLink, Remark: remark, Value: "wireguard://private@host:1"}
		if n, err := (&ClientExtrasService{}).AddExternalLink([]string{"one", "two"}, link); n != 0 || err == nil {
			t.Fatalf("bulk assignment accepted for %q", remark)
		}
	}
}

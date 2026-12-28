package service

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"testing"
)

func TestInboundRevision(t *testing.T) {
	v := model.Inbound{Settings: `{"clients":[]}`, Enable: true}
	v.Revision = inboundRevision(v)
	v.Up = 2
	v.Down = 99
	v.AllTime = 500
	if v.Revision != inboundRevision(v) {
		t.Fatal("traffic invalidated edit")
	}
	v.Settings = `{"clients":[{"email":"new"}]}`
	if v.Revision == inboundRevision(v) {
		t.Fatal("concurrent addition was missed")
	}
}

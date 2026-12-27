package service

import (
	"strings"
	"testing"
)

func TestKeepReverseTags(t *testing.T) {
	old := `{"clients":[{"id":"u","reverse":{"tag":"p"}}]}`
	if got := keepReverseTags(old, `{"clients":[{"id":"u","email":"e"}]}`); !strings.Contains(got, `"tag": "p"`) {
		t.Error("an edit that omits reverse must keep it:", got)
	}
	removed := `{"clients":[{"id":"u","reverse":null}]}`
	if got := keepReverseTags(old, removed); got != removed {
		t.Error("an explicit null removes it:", got)
	}
}

func TestFreeTunnelClients(t *testing.T) {
	got := freeTunnelClients(`{"clients":[{"id":"u","totalGB":5,"expiryTime":-1,"reverse":{"tag":"p"}},{"id":"v","totalGB":5}]}`)
	if strings.Count(got, `"totalGB": 0`) != 1 || !strings.Contains(got, `"expiryTime": 0`) || !strings.Contains(got, `"totalGB": 5`) {
		t.Error(got)
	}
}

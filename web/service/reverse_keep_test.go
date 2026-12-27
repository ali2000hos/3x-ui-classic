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

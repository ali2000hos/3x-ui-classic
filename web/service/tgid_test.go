package service

import (
	"strings"
	"testing"
)

func TestTelegramIDSentAsTextIsStoredAsNumber(t *testing.T) {
	got := freeTunnelClients(`{"clients":[{"email":"a","tgId":" 42 "},{"email":"b","tgId":""},{"email":"c","tgId":"@x"}]}`)
	for _, want := range []string{`"tgId": 42`, `"tgId": 0`, `"tgId": "@x"`} {
		if !strings.Contains(got, want) {
			t.Error(want, "not in", got)
		}
	}
}

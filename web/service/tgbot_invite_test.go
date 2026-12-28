package service

import (
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestClaimInvite(t *testing.T) {
	notifyTestDB(t, nil)
	db := database.GetDB()
	inbound := &model.Inbound{Tag: "in", Protocol: model.VLESS, Port: 1,
		Settings: `{"clients":[{"id":"1","email":"a","subId":"s1","enable":true},{"id":"2","email":"b","subId":"s2","tgId":7,"enable":true}]}`}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatal(err)
	}
	for _, email := range []string{"a", "b"} {
		db.Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: email, Enable: true})
	}
	var bot Tgbot
	for _, c := range []struct {
		subID string
		from  int64
		want  inviteOutcome
	}{
		{"nope", 9, inviteInvalid}, {"", 9, inviteInvalid}, {"s2", 9, inviteInvalid},
		{"s2", 7, inviteAlreadyOwned}, {"s1", 9, inviteBound}, {"s1", 8, inviteInvalid},
	} {
		got, _, err := bot.claimInvite(c.subID, c.from)
		if err != nil || got != c.want {
			t.Fatalf("%q by %d: %v %v", c.subID, c.from, got, err)
		}
	}
	clients, err := bot.inboundService.GetClients(mustInbound(t, inbound.Id))
	if err != nil || len(clients) != 2 || clients[0].TgID != 9 || clients[1].TgID != 7 {
		t.Fatal(clients, err)
	}
}

func mustInbound(t *testing.T, id int) *model.Inbound {
	t.Helper()
	inbound, err := (&InboundService{}).GetInbound(id)
	if err != nil {
		t.Fatal(err)
	}
	return inbound
}

func TestInvitePayloadAndLimit(t *testing.T) {
	payload, ok := encodeInvitePayload("a#b é")
	if got, decoded := decodeInvitePayload(payload); !ok || !decoded || got != "a#b é" {
		t.Fatal(payload, got)
	}
	if _, ok := encodeInvitePayload(""); ok {
		t.Fatal("a client without subId has no link")
	}
	now := time.Now()
	for range inviteAttemptLimit {
		if countInviteAttempt(1, now) > inviteAttemptLimit {
			t.Fatal("limited too early")
		}
	}
	if countInviteAttempt(1, now) != inviteAttemptLimit+1 || countInviteAttempt(1, now) <= inviteAttemptLimit+1 {
		t.Fatal("the admin is told once")
	}
	if countInviteAttempt(1, now.Add(2*time.Hour)) != 1 {
		t.Fatal("the window passes")
	}
}

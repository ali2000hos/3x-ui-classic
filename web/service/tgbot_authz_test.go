package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/mymmrac/telego"
	"github.com/op/go-logging"
)

func TestClientMayCall(t *testing.T) {
	owns := func(email string) bool { return email == "mine" }
	for data, want := range map[string]bool{
		"client_traffic": true, "client_sub_links": true, "client_commands": true,
		"client_individual_links": true, "client_qr_links": true, "client_sub_links mine": true, "client_qr_links mine": true,
		"client_individual_links mine": true,
		"client_guide":                 true, "guide_ios": true, "guide_other": false, "client_one_link mine": true,
		"client_one_link other": false, "link_one mine 0": true, "link_one other 0": false, "link_one mine": false, "client_sub_links other": false,
		// admin actions, reachable by a forged button before the allow-list
		"get_backup": false, "add_client": false, "add_client_submit_enable": false,
		"reset_all_traffics": false, "reset_all_traffics_c": false, "get_banlogs": false,
		"onlines": false, "inbounds": false, "client_get_usage mine": false, "": false,
	} {
		if got := clientMayCall(data, owns); got != want {
			t.Errorf("clientMayCall(%q) = %v", data, got)
		}
	}
}

func TestAnswersInPrivateChatsAndToAdmins(t *testing.T) {
	old := adminIds
	adminIds = []int64{1}
	restrictUnknown = true
	defer func() { adminIds, restrictUnknown = old, false }()

	admin, other := &telego.User{ID: 1}, &telego.User{ID: 2}
	private := telego.Chat{Type: telego.ChatTypePrivate}
	group := telego.Chat{Type: telego.ChatTypeSupergroup}
	if !answersIn(private, other) || !answersIn(group, admin) || !answersIn(private, admin) {
		t.Error("a private chat and an admin must be answered")
	}
	if answersIn(group, other) || answersIn(group, nil) {
		t.Error("others in a group must get nothing")
	}
	restrictUnknown = false
	if answersIn(group, nil) || answersIn(private, nil) {
		t.Error("messages without a sender cannot be processed")
	}
	if !answersIn(group, other) {
		t.Error("without the restriction a group is answered as before")
	}
}

func TestIsStranger(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	inbound := &model.Inbound{Tag: "in", Protocol: model.VLESS, Port: 4321, Settings: `{"clients":[{"email":"bound","tgId":77}]}`}
	if err := database.GetDB().Create(inbound).Error; err != nil {
		t.Fatal(err)
	}
	if err := database.GetDB().Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: "bound"}).Error; err != nil {
		t.Fatal(err)
	}
	bot := &Tgbot{}
	if bot.isStranger(78) {
		t.Error("without the restriction nobody is a stranger")
	}
	restrictUnknown = true
	defer func() { restrictUnknown = false }()
	if bot.isStranger(77) || !bot.isStranger(78) {
		t.Error("only the account bound to a client is not a stranger")
	}
}

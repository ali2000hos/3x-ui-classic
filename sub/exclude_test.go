package sub

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestExcludedInboundsStayOutOfSubscriptions(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	for i, tag := range []string{"a", "b"} {
		in := model.Inbound{Tag: tag, Port: 1000 + i, Enable: true, Protocol: "vless",
			Settings: `{"clients":[{"email":"` + tag + `","subId":"s"}]}`}
		if err := db.Create(&in).Error; err != nil {
			t.Fatal(err)
		}
	}
	s := &SubService{}
	all, err := s.getInboundsBySubId("s")
	if err != nil || len(all) != 2 {
		t.Fatal(len(all), err)
	}
	db.Create(&model.Setting{Key: "subExcludeInbounds", Value: " " + "1 ,7"})
	left, err := s.getInboundsBySubId("s")
	if err != nil || len(left) != 1 || left[0].Tag != "b" {
		t.Fatal(len(left), err)
	}
	// the inbound's own switch works beside the list
	db.Model(model.Inbound{}).Where("tag = ?", "b").Update("exclude_from_sub", true)
	if left, err = s.getInboundsBySubId("s"); err != nil || len(left) != 0 {
		t.Fatal(len(left), err)
	}
}

func TestSubscriptionOrder(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	for i, in := range []model.Inbound{{Tag: "a"}, {Tag: "b", SubSortIndex: -1}, {Tag: "c"}, {Tag: "d", SubSortIndex: 2}} {
		in.Port, in.Enable, in.Protocol = 1000+i, true, "vless"
		in.Settings = `{"clients":[{"email":"` + in.Tag + `","subId":"s"}]}`
		if err := database.GetDB().Create(&in).Error; err != nil {
			t.Fatal(err)
		}
	}
	got, err := (&SubService{}).getInboundsBySubId("s")
	order := ""
	for _, in := range got {
		order += in.Tag
	}
	if err != nil || order != "bacd" {
		t.Fatal(order, err)
	}
}

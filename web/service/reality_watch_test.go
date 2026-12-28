package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestRealityWatch(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	old := realityCheck
	defer func() { realityCheck = old }()
	realityCheck = func(target, _ string) (bool, bool, string) {
		return target == "good.example:443", false, "good.example"
	}
	stream := func(spares string) string {
		return `{"security":"reality","realitySettings":{"target":"dead.example:443","serverNames":["dead.example"],"settings":{` + spares + `}}}`
	}
	watched := &model.Inbound{Tag: "a", Port: 1, Enable: true, StreamSettings: stream(`"fallbackTargets":["bad.example:443","good.example:443"]`)}
	other := &model.Inbound{Tag: "b", Port: 2, Enable: true, StreamSettings: stream(``)}
	for _, in := range []*model.Inbound{watched, other} {
		if err := database.GetDB().Create(in).Error; err != nil {
			t.Fatal(err)
		}
	}
	s := &RealityWatchService{}
	if first, second := s.Check(), s.Check(); first || second {
		t.Fatal("moved before the third failure")
	}
	if !s.Check() {
		t.Fatal("did not move")
	}
	var got, untouched model.Inbound
	database.GetDB().First(&got, watched.Id)
	database.GetDB().First(&untouched, other.Id)
	compact := strings.Join(strings.Fields(got.StreamSettings), "")
	if !strings.Contains(compact, `"target":"good.example:443"`) || !strings.Contains(compact, `"serverNames":["good.example","dead.example"]`) {
		t.Fatal(got.StreamSettings)
	}
	if untouched.StreamSettings != other.StreamSettings {
		t.Fatal("an inbound without spares was changed")
	}
}

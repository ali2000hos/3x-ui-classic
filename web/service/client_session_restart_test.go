package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	xuilogger "github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/op/go-logging"
)

// without a running core the API removal of an unknown user fails, so only clients
// that the test does not expect an API call for can tell the setting apart
func TestRestartOnClientRemoveSetting(t *testing.T) {
	xuilogger.InitLogger(logging.ERROR)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &InboundService{}
	if s.restartOnClientRemove() {
		t.Fatal("must be off by default")
	}
	if err := database.GetDB().Create(&model.Setting{Key: "restartXrayOnClientRemove", Value: "true"}).Error; err != nil {
		t.Fatal(err)
	}
	if !s.restartOnClientRemove() {
		t.Fatal("stored value ignored")
	}
}

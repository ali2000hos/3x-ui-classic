package job

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// "bob" must not be found inside "bobby": the wrong inbound means no IP limit.
func TestInboundByEmailIsExact(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	database.GetDB().Create(&model.Inbound{Tag: "empty", Port: 3}) // must not break the query
	database.GetDB().Create(&model.Inbound{Tag: "a", Port: 1, Settings: `{"clients":[{"email":"bobby"}]}`})
	database.GetDB().Create(&model.Inbound{Tag: "b", Port: 2, Settings: `{"clients":[{"email":"bob"}]}`})
	inbound, err := (&CheckClientIpJob{}).getInboundByEmail("bob")
	if err != nil || inbound.Tag != "b" {
		t.Fatal(err, inbound)
	}
}

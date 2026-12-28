package job

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// "bob" must not be found inside "bobby": the wrong inbound means no IP limit.
func TestClientLookupAndLimitProbe(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	j := &CheckClientIpJob{}
	database.GetDB().Create(&model.Inbound{Tag: "empty", Port: 3})                              // must not break the queries
	database.GetDB().Create(&model.Inbound{Tag: "odd", Port: 4, Settings: `{"clients":["x"]}`}) // nor must this
	database.GetDB().Create(&model.Inbound{Tag: "a", Port: 1, Settings: `{"clients":[{"email":"bobby","limitIp":0}]}`})
	if j.hasLimitIp() {
		t.Fatal("limit found where none is set")
	}
	database.GetDB().Create(&model.Inbound{Tag: "b", Port: 2, Settings: `{"clients":[{"email":"bob","limitIp":2}]}`})
	if !j.hasLimitIp() {
		t.Fatal("limit not found")
	}
	owners, err := j.clientsByEmail()
	if err != nil || owners["bob"].inbound.Tag != "b" || owners["bob"].client.LimitIP != 2 {
		t.Fatal(err, owners)
	}
}

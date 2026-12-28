package job

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestTrafficAlertJob(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })
	db := database.GetDB()
	row := &xray.ClientTraffic{Email: "heavy", Up: 100 << 20}
	if err := db.Create(row).Error; err != nil {
		t.Fatal(err)
	}
	j := NewTrafficAlertJob(10 * time.Minute)
	start := time.Now()
	check := func(minute int) string {
		msg, err := j.check(start.Add(time.Duration(minute)*time.Minute), 50, 10)
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	if check(0) != "" {
		t.Fatal("usage from before the first check has no date")
	}
	db.Model(row).Update("down", 60<<20)
	if msg := check(1); !strings.Contains(msg, "heavy") {
		t.Fatalf("alert: %q", msg)
	}
	if check(2) != "" {
		t.Fatal("reported once")
	}
}

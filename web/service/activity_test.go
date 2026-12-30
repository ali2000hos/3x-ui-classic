package service

import (
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestActivityIsolation(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	in := model.Inbound{UserId: 2, Tag: "demo", Protocol: model.VLESS, Port: 33456}
	if err := db.Create(&in).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix() / 3600
	for _, hour := range []int64{now - 24, now - 23, now, now} {
		recordProtocolHour(db, &xray.Traffic{Tag: in.Tag, Up: 2, Down: 4}, hour)
	}
	r, e := Activity(2, true)
	if e != nil || len(r.Hours) != 2 || r.Hours[0].Bytes+r.Hours[1].Bytes != 18 {
		t.Fatal(r, e)
	}
	if r, e := Activity(1, true); e != nil || len(r.Hours) > 0 {
		t.Fatal("wrong owner")
	}
	start := time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC).Unix() / 3600
	for _, h := range []int64{start - 1, start, start + 24, start + 25, start + 26} {
		recordProtocolHour(db, &xray.Traffic{Tag: in.Tag, Up: 2, Down: 4}, h)
	}
	rows, e := trafficPeriods(db, 2, start+25)
	if e != nil || len(rows) != 1 || rows[0].Daily != 12 || rows[0].Monthly != 18 || rows[0].FirstHour != start {
		t.Fatal(rows, e)
	}
	second := model.Inbound{UserId: 2, Tag: "second", Protocol: model.VLESS, Port: 33457}
	if err := db.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	recordProtocolHour(db, &xray.Traffic{Tag: second.Tag, Up: 7}, start+26)
	periods, err := inboundPeriods(db, 2, start+26)
	if err != nil || len(periods) != 2 {
		t.Fatal(periods, err)
	}
	for _, v := range periods {
		if v.InboundID == in.Id && (v.Monthly != 24 || v.Daily != 18 || v.FirstDay != start/24) || v.InboundID == second.Id && (v.Monthly != 7 || v.Daily != 7) || v.InboundID == 0 {
			t.Fatal(v)
		}
	}
	if other, err := inboundPeriods(db, 1, start+26); err != nil || len(other) > 0 {
		t.Fatal(other, err)
	}
	if rows, e = trafficPeriods(db, 1, start+25); e != nil || len(rows) != 0 {
		t.Fatal("tenant isolation", rows, e)
	}
}
func TestValidateResolvers(t *testing.T) {
	for _, raw := range []string{`{"serverName":"example.org","settings":{"echConfigList":"udp://1.1.1.1"}}`, `{"echConfigList":"example.org+https://1.1.1.1/dns-query"}`, `{"tlsSettings":{"settings":{"echConfigList":"example.org+udp://1.1.1.1"}}}`, `{"dns":{"servers":["https+local://[::1]:443/custom","https://doh.example.org/","https://doh.example.org"]}}`, `{"echConfigList":"https://1.1.1.1/dns-query"}`} {
		if e := validateResolvers(raw); e != nil {
			t.Fatal(e)
		}
	}
	for _, raw := range []string{`{"echConfigList":"example.org+http://example.org/a"}`, `{"tlsSettings":{"echServerKeys":"AAAA"}}`, `{"dns":{"servers":[{"address":"https://user@host:99999/query"}]}}`, `{"echConfigList":"AAA="}`, `{"echConfigList":"example.org+https://host:0/a"}`} {
		if e := validateResolvers(raw); e == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	old := `{"outbounds":[{"tag":"proxy","streamSettings":{"tlsSettings":{"echConfigList":"AAA="}}}]}`
	if e := validateResolvers(old, old); e != nil {
		t.Fatal("stored value blocks an unrelated save", e)
	}
	if e := validateResolvers(old, `{}`); e == nil || !strings.HasPrefix(e.Error(), "proxy: ") {
		t.Fatal("outbound not named", e)
	}
}

func TestRecentTransfer(t *testing.T) {
	if e := database.InitDB(filepath.Join(t.TempDir(), "x.db")); e != nil {
		t.Fatal(e)
	}
	defer database.CloseDB()
	in := &model.Inbound{Id: 314}
	if got := RecentTransfer(in); got.State != "skip" {
		t.Fatal(got)
	}
	if e := database.GetDB().Create(&xray.ClientTraffic{InboundId: 314, Email: "sample", LastOnline: time.Now().UnixMilli()}).Error; e != nil {
		t.Fatal(e)
	}
	if got := RecentTransfer(in); got.State != "observed" {
		t.Fatal(got)
	}
}
func TestXrayGeneratedECH(t *testing.T) {
	exe := os.Getenv("XRAY_ECH_TEST_BINARY")
	if exe == "" {
		t.Skip("no local Xray executable")
	}
	out, e := exec.Command(exe, "tls", "ech", "--serverName", "example.org").Output()
	if e != nil {
		t.Fatal(e)
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) < 4 || !validECH(lines[1], false, "") || !validECH(lines[3], true, "") {
		t.Fatal("generated ECH rejected")
	}
	if validECH(lines[3], false, "") || validECH(lines[1], true, "") {
		t.Fatal("exchanged key and config")
	}
}

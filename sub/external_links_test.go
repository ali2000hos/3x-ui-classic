package sub

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/op/go-logging"
)

func TestExternalLinksFollowTheClient(t *testing.T) {
	logger.InitLogger(logging.ERROR)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	db.Create(&xray.ClientTraffic{Email: "a", Enable: true})

	agent := ""
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent = r.UserAgent()
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte("vless://far@h:1#far\nhapp://routing/off\nhello\n"))))
	}))
	defer source.Close()

	extras := &service.ClientExtrasService{}
	rows := []model.ClientExternalLink{
		{Kind: "link", Value: "trojan://p@h:2#old", Remark: "My name"},
		{Kind: "subscription", Value: source.URL, UserAgent: "agent/1"},
	}
	if err := extras.SetExternalLinks("a", rows); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []model.ClientExternalLink{{Kind: "link", Value: "happ://x"}, {Kind: "subscription", Value: "file:///etc/passwd"}} {
		if extras.SetExternalLinks("a", []model.ClientExternalLink{bad}) == nil {
			t.Fatal("accepted", bad.Value)
		}
	}
	if extras.SetExternalLinks("nobody", rows) == nil {
		t.Fatal("accepted an unknown client")
	}

	// adding to several clients skips unknown ones and those that have the link
	db.Create(&xray.ClientTraffic{Email: "c", Enable: true})
	added, err := extras.AddExternalLink([]string{"a", "c", "c", "nobody"}, model.ClientExternalLink{Kind: "link", Value: rows[0].Value})
	if err != nil || added != 1 {
		t.Fatal(added, err)
	}

	s := NewSubService(false, "-ieo")
	// the guard refuses a loopback source
	if got := s.externalLinks([]string{"a"}); strings.Join(got, ",") != "trojan://p@h:2#My%20name" {
		t.Fatal(got)
	}
	guard := guardExternalDial
	guardExternalDial = func(string, string, syscall.RawConn) error { return nil }
	t.Cleanup(func() { guardExternalDial = guard })
	clear(externalCache.m)
	if got := s.externalLinks([]string{"a"}); strings.Join(got, ",") != "trojan://p@h:2#My%20name,vless://far@h:1#far" || agent != "agent/1" {
		t.Fatal(got, agent)
	}

	// rename, then delete: a new client with the same email starts clean
	inbounds := &service.InboundService{}
	if err := inbounds.UpdateClientIPs(db, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if got, _ := extras.ExternalLinks("b"); len(got) != 2 {
		t.Fatal(got)
	}
	if err := inbounds.DelClientStat(db, "b"); err != nil {
		t.Fatal(err)
	}
	if got, _ := extras.ExternalLinks("a", "b"); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestStillInService(t *testing.T) {
	on := xray.ClientTraffic{Email: "a", Enable: true, Up: 5}
	for name, c := range map[string]struct {
		client model.Client
		want   bool
	}{
		"active":   {model.Client{Enable: true, TotalGB: 10}, true},
		"disabled": {model.Client{}, false},
		"expired":  {model.Client{Enable: true, ExpiryTime: 1}, false},
		"used up":  {model.Client{Enable: true, TotalGB: 5}, false},
	} {
		if got := stillInService(c.client, on); got != c.want {
			t.Error(name, got)
		}
	}
}

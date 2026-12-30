package sub

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestExternalLinksFollowTheClient(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	db.Create(&xray.ClientTraffic{Email: "a", Enable: true})

	agent := ""
	var status atomic.Int32
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent = r.UserAgent()
		if code := status.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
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

	if state, when, n := controller.ExternalLinkHealth(rows[1]); state != "ok" || when <= 0 || n != 1 {
		t.Fatal(state, when, n)
	}
	rows = append(rows, model.ClientExternalLink{Kind: "link", Value: "wireguard://private@h:1", Remark: "profile:warp"})
	if e := extras.SetExternalLinks("a", rows); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(strings.Join(s.externalLinks([]string{"a"}), " "), "private") {
		t.Fatal("reserved key in links")
	}
	if e := extras.SetExternalLinks("a", rows[:2]); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		code  int32
		state string
		n     int
	}{{503, "stale", 1}, {410, "error", 0}} {
		status.Store(tc.code)
		cached := externalCache.m[source.URL+"\nagent/1"]
		cached.done = make(chan struct{})
		cached.refresh(rows[1].Value, rows[1].UserAgent)
		if state, _, n := controller.ExternalLinkHealth(rows[1]); state != tc.state || n != tc.n {
			t.Fatal(state, n)
		}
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

func TestExternalLinkLists(t *testing.T) {
	for _, body := range []string{"[]", `{"links":[]}`, "W10="} {
		if got := shareLinksIn([]byte(body)); got == nil || len(got) != 0 {
			t.Fatal("empty list did not revoke links")
		}
	}
	if got := shareLinksIn([]byte("not-a-config")); got != nil {
		t.Fatal("malformed response replaced cache")
	}
	for _, body := range []string{`["vless://u@h:1","vless://u@h:1","vless://malformed","file:///tmp/x"]`, `{"links":["vless://u@h:1"],"script":"ignored"}`, "vless://u@h:1\nvless://u@h:1"} {
		for _, raw := range []string{body, base64.RawStdEncoding.EncodeToString([]byte(body))} {
			if got := shareLinksIn([]byte(raw)); len(got) != 1 || got[0] != "vless://u@h:1" {
				t.Fatal(got)
			}
		}
	}
}

func TestProviderSubscription(t *testing.T) {
	old := externalClient
	defer func() { externalClient = old }()
	link := "vless://" + testUUID + "@example.org:443?security=tls&sni=example.org&type=ws&path=%2Fa#outer"
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/base64":
			w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(link))))
		case "/raw":
			w.Write([]byte(link))
		default:
			http.Redirect(w, r, "/raw", http.StatusFound)
		}
	}))
	defer s.Close()
	if _, e := providerSubscription(s.URL + "/raw"); e == nil {
		t.Fatal("private address accepted")
	}
	externalClient = s.Client()
	for _, suffix := range []string{"/base64", "/raw"} {
		data, e := providerSubscription(s.URL + suffix)
		if e != nil || data != link {
			t.Fatal("subscription rejected", e)
		}
		if _, e = importSingOutbounds(data); e != nil {
			t.Fatal(e)
		}
	}
	two := strings.Replace(link, "example.org", "second.example.org", 1)
	preview, _, e := selectSubscriptionServers(link+"\n"+two, "")
	if e != nil || len(preview) != 2 || strings.Contains(strings.Join(preview, ""), testUUID) {
		t.Fatal("subscription preview unsafe", e)
	}
	_, picked, e := selectSubscriptionServers(two+"\n"+link, preview[0])
	if e != nil || picked != link {
		t.Fatal("selected wrong subscription server", e)
	}
	if _, _, e = selectSubscriptionServers(two, preview[0]); e == nil {
		t.Fatal("removed server bypass")
	}
	for _, address := range []string{s.URL + "/redirect?key=hidden", "http://example.test/hidden", s.URL + "/raw#hidden"} {
		if _, e := providerSubscription(address); e == nil || strings.Contains(e.Error(), "hidden") {
			t.Fatal("invalid source or disclosure")
		}
	}
}

// Apps accept forms that url.Parse refuses, so a provider's links are passed on unchanged.
func TestExternalLinkForms(t *testing.T) {
	for _, link := range []string{
		"hysteria2://pw@h.example:443,20000-50000/?sni=a",
		"hysteria2://pw@h.example:20000-50000/?sni=a",
		"hysteria2://pw@h.example/?sni=a",
		"vless://u@h.example:443?type=ws#100% name",
		"vless://u@h.example:443?path=/a;b&type=ws",
		"trojan://u@h.example:443?path=/%&type=ws",
		"wireguard://abc/def+g=@h.example:51820?publickey=a",
		"vmess://u@h.example:443?type=ws",
		"vmess://e30%3D",
	} {
		if got := shareLinksIn([]byte(link)); len(got) != 1 || got[0] != link {
			t.Error(link, got)
		}
	}
	if got := shareLinksIn([]byte(`["vless://u@h:1\r\nX-Header: y","vless://u@h:1\u0000"]`)); len(got) != 0 {
		t.Error("control characters", got)
	}
}

package sub

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"github.com/mhsanaei/3x-ui/v2/util/ratelimit"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"golang.org/x/net/dns/dnsmessage"
	"gorm.io/gorm"
)

func TestPrivateDNS(t *testing.T) {
	testDB(t)
	db := database.GetDB()
	if err := db.Create(&model.Setting{Key: "subURI", Value: "https://sub.example/sub/"}).Error; err != nil {
		t.Fatal(err)
	}
	e := gin.New()
	const profile = `[{"name":"private","localDNS":"1.1.1.1","remoteDNS":"https://upstream.example/dns-query","privateDoH":true}]`
	a := NewSUBController(e.Group("/"), "/sub/", "/json/", "/clash/", true, true, false, false, "-ieo", "10", "", "", "", "", "", "", "", "", false, "", SubOptions{JsonProfiles: profile})
	if a.doh == nil {
		t.Fatal("relay disabled")
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q dnsmessage.Message
		if q.Unpack(raw) != nil || q.ID != 0 || len(q.Additionals) != 0 || r.Header.Get("Cookie") != "" || r.Method != "POST" {
			t.Error("unexpected request")
			return
		}
		q.Response = true
		q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 10}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
		data, _ := q.Pack()
		w.Header().Set("Content-Type", dnsMedia)
		w.Write(data)
	}))
	defer upstream.Close()
	a.doh.client.Transport = upstream.Client().Transport
	a.subJsonService.profiles[0].RemoteDNS = upstream.URL + "/dns-query"
	const path = "/sub/s?profile=private&export="
	if get(e, path+"xray", "X-Forwarded-Proto", "https").Code != 403 {
		t.Fatal("insecure mint")
	}
	if err := (&service.ClientExtrasService{}).SetDeviceLimit("b", 1); err != nil {
		t.Fatal(err)
	}
	fetch := func(format string) *httptest.ResponseRecorder {
		return get(e, "https://untrusted.example"+path+format, "X-HWID", "device-1")
	}
	if w := fetch("doh-health"); w.Code != 200 {
		t.Fatal("health", w.Code)
	}
	bundle := fetch("zip")
	z, err := zip.NewReader(bytes.NewReader(bundle.Body.Bytes()), int64(bundle.Body.Len()))
	if err != nil || bundle.Header().Get("X-Skipped-Configs") != "links.txt" {
		t.Fatal("private archive", err)
	}
	report, err := z.Open("compatibility.txt")
	if err != nil {
		t.Fatal(err)
	}
	notes, err := io.ReadAll(report)
	report.Close()
	if err != nil || !bytes.Contains(notes, []byte("private DNS")) || bytes.Contains(notes, []byte(testUUID)) || bytes.Contains(notes, []byte("/doh/")) {
		t.Fatal("unsafe archive report")
	}
	var ticket string
	for _, format := range []string{"xray", "sing-box", "mihomo"} {
		w := fetch(format)
		ticket = regexp.MustCompile(`/sub/doh/[a-zA-Z0-9_-]+`).FindString(w.Body.String())
		if ticket == "" || strings.Contains(w.Body.String(), upstream.URL) || strings.Contains(ticket, "device-1") {
			t.Fatal(format, w.Code, "missing or unsafe grant")
		}
	}
	if a.subJsonService.profiles[0].RemoteDNS != upstream.URL+"/dns-query" {
		t.Fatal("modified shared profile")
	}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, _ := msg.Pack()
	url := "https://sub.example" + ticket
	query := "?dns=" + base64.RawURLEncoding.EncodeToString(data)
	if get(e, url+"x"+query).Code != 404 || get(e, ticket+query).Code != 404 {
		t.Fatal("unprotected resolver")
	}
	w := get(e, url+query, "Cookie", "test=1")
	var answer dnsmessage.Message
	if w.Code != 200 || answer.Unpack(w.Body.Bytes()) != nil || answer.ID != 42 || len(answer.Answers) != 1 {
		t.Fatal("GET", w.Code)
	}
	req := httptest.NewRequest("POST", url, bytes.NewReader(data))
	req.Header.Set("Content-Type", dnsMedia)
	w = httptest.NewRecorder()
	e.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal("POST", w.Code)
	}
	expired, _ := json.Marshal(dnsGrant{Sub: "s", Profile: "private", Until: time.Now().Unix() - 1})
	bad := a.doh.base + base64.RawURLEncoding.EncodeToString(a.doh.seal.Seal(nil, nil, expired, []byte(a.doh.base)))
	if get(e, bad+query).Code != 404 {
		t.Fatal("expired grant")
	}
	a.doh.subs = ratelimit.New(1, time.Minute)
	if get(e, url+query).Code != 200 || get(e, url+query).Code != 429 {
		t.Fatal("subscription rate")
	}
	a.doh.subs = ratelimit.New(300, time.Minute)
	if err := db.Model(&model.ClientDevice{}).Where("sub_id=?", "s").Update("blocked", true).Error; err != nil {
		t.Fatal(err)
	}
	if get(e, url+query).Code != 403 {
		t.Fatal("revoked device")
	}
}

func TestCompatibilityReport(t *testing.T) {
	testDB(t)
	e := gin.New()
	a := NewSUBController(e.Group("/"), "/sub/", "/json/", "/clash/", true, true, false, false, "-ieo", "10", "", "", "", "", "", "", "", "", false, "", SubOptions{JsonProfiles: `[{"name":"secure","ech":"require"}]`})
	activeSubscriptions.Store(a)
	defer activeSubscriptions.CompareAndSwap(a, nil)
	w := get(e, "/sub/s?export=report&profile=secure", "User-Agent", "NekoBox/1.4.2 (sensitive)")
	report := w.Body.String()
	if w.Code != 200 || !strings.Contains(report, "#1") || strings.Contains(report, testUUID) || strings.Contains(report, "sensitive") || !strings.Contains(report, "NekoBox") {
		t.Fatal("bad report", w.Code, report)
	}
	if controller.ClientCompatibility(10, "b", "secure") != "" || controller.ClientCompatibility(0, "b", "secure") == "" {
		t.Fatal("wrong owner scope")
	}
	if get(e, "/sub/s?export=sing-box", "User-Agent", "NekoBox/1.4.2").Code != 422 || get(e, "/sub/s?export=sing-box&version=1.14.12", "User-Agent", "NekoBox/1.4.2").Code != 200 {
		t.Fatal("app override")
	}
	if get(e, "/sub/s?export=doh-health").Code != 404 {
		t.Fatal("health enabled by default")
	}
}

// One page asks for many names at once, and a burst must not repeat the database work.
func TestPrivateDNSBurst(t *testing.T) {
	testDB(t)
	db := database.GetDB()
	if err := db.Create(&model.Setting{Key: "subURI", Value: "https://sub.example/sub/"}).Error; err != nil {
		t.Fatal(err)
	}
	e := gin.New()
	a := NewSUBController(e.Group("/"), "/sub/", "/json/", "/clash/", true, true, false, false, "-ieo", "10", "", "", "", "", "", "", "", "", false, "", SubOptions{JsonProfiles: `[{"name":"private","localDNS":"1.1.1.1","remoteDNS":"https://upstream.example/dns-query","privateDoH":true}]`})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(40 * time.Millisecond)
		raw, _ := io.ReadAll(r.Body)
		raw[2] |= 0x80 // a response without answers
		w.Header().Set("Content-Type", dnsMedia)
		w.Write(raw)
	}))
	defer upstream.Close()
	a.doh.client.Transport = upstream.Client().Transport
	a.subJsonService.profiles[0].RemoteDNS = upstream.URL + "/dns-query"
	var checks atomic.Int32
	if err := db.Callback().Query().Before("gorm:query").Register("count", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*[]*model.Inbound); ok {
			checks.Add(1)
		}
	}); err != nil {
		t.Fatal(err)
	}
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, _ := msg.Pack()
	ask := func(sub string) int {
		grant, _ := json.Marshal(dnsGrant{Sub: sub, Profile: "private", Until: time.Now().Add(time.Hour).Unix()})
		ticket := base64.RawURLEncoding.EncodeToString(a.doh.seal.Seal(nil, nil, grant, []byte(a.doh.base)))
		return get(e, "https://sub.example/sub/doh/"+ticket+"?dns="+base64.RawURLEncoding.EncodeToString(data)).Code
	}
	var wg sync.WaitGroup
	for range 60 {
		wg.Go(func() {
			if code := ask("s"); code != 200 {
				t.Error("burst", code)
			}
		})
	}
	wg.Wait()
	if n := checks.Load(); n != 1 {
		t.Error("subscription checks", n)
	}
	for range 2 { // the second answer comes from the first check
		if ask("other") != 404 || checks.Load() != 2 {
			t.Error("unknown subscription", checks.Load())
		}
	}
	// a client switched off loses the resolver when the check is repeated
	if err := db.Exec(`UPDATE inbounds SET enable = false`).Error; err != nil {
		t.Fatal(err)
	}
	a.doh.access.Range(func(key, _ any) bool {
		a.doh.access.Store(key, dnsAccess{ok: true, until: time.Now()})
		return true
	})
	if code := ask("s"); code != 404 {
		t.Error("switched off", code)
	}
}

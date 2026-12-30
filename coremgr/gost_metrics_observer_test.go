package coremgr

import (
	"crypto/rand"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func TestGostIdentityGuard(t *testing.T) {
	o := &gostObserver{name: "one", token: rand.Text(), identity: GostIdentity{User: "alice"}}
	event := `{"events":[{"kind":"handler","service":"one","type":"stats","client":"alice","stats":{"currentConns":1,"totalConns":1,"inputBytes":10,"outputBytes":11}}]}`
	send := func(body string, authorized bool) int {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if authorized {
			r.Header.Set("Authorization", "Bearer "+o.token)
		}
		w := httptest.NewRecorder()
		o.ServeHTTP(w, r)
		return w.Code
	}
	if send(event, false) != 403 || send(strings.Repeat("x", 5000), true) != 400 {
		t.Fatal("unprotected observer")
	}
	for _, pair := range [][2]string{{"alice", "127.0.0.1"}, {"alice", "bob"}, {"one", "two"}, {"handler", "service"}} {
		if send(strings.Replace(event, pair[0], pair[1], 1), true) != 400 {
			t.Fatal("untrusted identity")
		}
	}
	if o.snapshot().At != 0 || send(event, true) != 200 || o.snapshot().InputBytes != 10 || send(strings.Replace(event, "10", "9", 1), true) != 400 {
		t.Fatal("incorrect identity sample")
	}
}

func TestGostIdentityLive(t *testing.T) {
	if os.Getenv("GOST22") == "" {
		t.Skip("requires GOST22 release fixtures")
	}
	for _, release := range drivers["gost"].Releases {
		t.Run(release.Version, func(t *testing.T) { gostIdentityLive(t, release) })
	}
}

func gostIdentityLive(t *testing.T, release Release) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	gostInstallTest(t, m, release)
	dial := func(user string) net.Conn {
		i := Instance{Kind: "gost", Name: user + "Svc", Version: release.Version, Port: gostTestPort(t), Options: map[string]string{"mode": "socks5", "username": user, "password": rand.Text(), "metricsPort": strconv.Itoa(gostTestPort(t))}}
		for _, action := range []string{"create", "start"} {
			if _, err := m.ConfirmedAction(action, i, true); err != nil {
				t.Fatal(err)
			}
		}
		connect := func(secret string) (net.Conn, error) {
			d, err := proxy.SOCKS5("tcp", addr(i), &proxy.Auth{User: user, Password: secret}, &net.Dialer{Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			return d.Dial("tcp", listener.Addr().String())
		}
		if c, e := connect(rand.Text()); e == nil {
			c.Close()
			t.Fatal("wrong password accepted")
		}
		c, e := connect(i.Options["password"])
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	transfer := func(c net.Conn, text string) bool {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e := io.WriteString(c, text); e != nil {
			return false
		}
		buf := make([]byte, len(text))
		_, e := io.ReadFull(c, buf)
		return e == nil && string(buf) == text
	}
	a, b := dial("alice"), dial("bob")
	if !transfer(a, "first") || !transfer(b, "second") {
		t.Fatal("initial transfer failed")
	}
	var users []GostStats
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		users = m.GostStats(t.Context())
		if len(users) == 2 && users[0].Identity != nil && users[1].Identity != nil && users[0].Identity.InputBytes == 5 && users[1].Identity.InputBytes == 6 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(users) != 2 {
		t.Fatal("missing services")
	}
	for j, user := range []string{"alice", "bob"} {
		id := users[j].Identity
		if id == nil || id.User != user || id.TotalConns != 1 || id.CurrentConns != 1 || id.InputBytes != uint64(5+j) || id.OutputBytes < id.InputBytes {
			t.Fatalf("bad identity %+v", id)
		}
	}
	x := Instance{Name: users[0].Name, Options: map[string]string{"disconnectUser": "alice", "generation": users[1].Identity.Generation}}
	if _, err = m.ConfirmedAction("restart", x, true); err == nil {
		t.Fatal("accepted foreign generation")
	}
	x.Options["generation"] = users[0].Identity.Generation
	if _, err = m.ConfirmedAction("restart", x, false); err == nil {
		t.Fatal("missing confirmation")
	}
	if _, err = m.ConfirmedAction("restart", x, true); err != nil {
		t.Fatal(err)
	}
	if transfer(a, "must fail") || !transfer(b, "still open") {
		t.Fatal("disconnect isolation")
	}
	if _, err = m.ConfirmedAction("restart", x, true); err == nil {
		t.Fatal("stale action")
	}
}

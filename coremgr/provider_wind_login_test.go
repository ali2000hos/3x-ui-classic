package coremgr

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestWindLogin(t *testing.T) {
	t.Setenv("XUI_WINDSCRIBE_LOGIN_SHA256", "")
	if WindscribeLoginAvailable() {
		t.Fatal("unconfigured helper advertised")
	}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := Instance{Kind: VPN, Version: "1.14.12", Name: "account", Options: map[string]string{"provider": "windscribe", "method": "openvpn"}}
	owner := [32]byte{1}
	master, secret, challenge := rand.Text(), rand.Text(), rand.Text()
	a := ProviderLogin{Email: "example", Password: master}
	var client *http.Client
	result := windResponse{Step: "need_captcha", Challenge: challenge, Captcha: "A B C"}
	invoke := func(ctx context.Context, b []byte) (windResponse, error) {
		var in map[string]string
		if json.Unmarshal(b, &in) != nil || in["password"] != master || in["username"] != "example" {
			t.Fatal("invalid helper input")
		}
		if result.Step == "need_totp" && (in["challenge"] != challenge || in["solution"] != "ABC") {
			t.Fatal("challenge mismatch")
		}
		if result.Step == "done" && in["code"] != "123456" {
			t.Fatal("missing second factor")
		}
		return result, nil
	}
	run := func(action, relay string, ok bool) string {
		t.Helper()
		text, e := m.windSignIn(t.Context(), owner, a, i, action, relay, client, invoke)
		if (e == nil) != ok || strings.Contains(text, master) || strings.Contains(text, secret) || strings.Contains(text, challenge) {
			t.Fatal(action, "unexpected result", e)
		}
		return text
	}
	var view struct{ ID, Step string }
	if json.Unmarshal([]byte(run("windscribeLogin", "", true)), &view) != nil || view.ID == "" || view.Step != "need_captcha" {
		t.Fatal("missing challenge")
	}
	first := view.ID
	owner[0] = 2
	run("windscribeLogin", "", false)
	owner[0] = 1
	a.KeepSession = true
	run("windscribeLogin", "", false)
	if m.windLogin.current == nil || m.windLogin.current.id != first {
		t.Fatal("rejected request ended a pending sign-in")
	}
	a.KeepSession = false
	if json.Unmarshal([]byte(run("windscribeLogin", "", true)), &view) != nil || view.ID == first {
		t.Fatal("reloaded page could not start again")
	}
	a.ID = view.ID
	a.Answer = "ABC"
	owner[0] = 2
	run("windscribeLogin", "", false)
	owner[0] = 1
	result = windResponse{Step: "need_totp"}
	run("windscribeLogin", "", true)
	a.Answer = ""
	a.Code = "123456"
	result = windResponse{Step: "done", Username: "fixture", Password: master, Premium: true, Servers: []string{"invalid.example"}}
	run("windscribeLogin", "", false)
	if m.windLogin.current != nil {
		t.Fatal("accepted primary password as service credentials")
	}
	a.ID = ""
	client = windscribeFixture(t)
	list, e := ListWindscribeRelays(t.Context(), client)
	if e != nil || len(list) < 2 {
		t.Fatal("fixture", e)
	}
	result.Password = secret
	result.Servers = []string{list[0]}
	if json.Unmarshal([]byte(run("windscribeLogin", "", true)), &view) != nil || view.Step != "done" {
		t.Fatal("login failed")
	}
	a = ProviderLogin{ID: view.ID}
	hosts := run("providerRelays", "", true)
	if !strings.Contains(hosts, list[0]) || strings.Contains(hosts, list[1]) {
		t.Fatal("account filter failed")
	}
	run("providerCreate", list[1]+"/tcp", false)
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("requires sing-box archive")
	}
	raw, e := os.ReadFile(os.Getenv("SB_RELEASE"))
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Install(t.Context(), VPN, i.Version, &http.Client{Transport: testArchive(raw)}, false); e != nil {
		t.Fatal(e)
	}
	run("providerCreate", list[0]+"/tcp", true)
	run("providerCreate", list[0]+"/tcp", false)
	settings, _ := json.Marshal(m.instances)
	public, _ := json.Marshal(m.Snapshot())
	if strings.Contains(string(settings), master) || !strings.Contains(string(settings), secret) || strings.Contains(string(public), secret) {
		t.Fatal("credential storage")
	}
}

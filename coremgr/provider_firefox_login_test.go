package coremgr

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirefoxSignInFlow(t *testing.T) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := firefoxTestProfile()
	delete(i.Options, "profile")
	const id = "abcd1234abcd1234abcd1234"
	owner := [32]byte{1}
	dir := t.TempDir()
	account := filepath.Join(dir, "accounts", "abcd1234abcd")
	if err := os.MkdirAll(account, 0700); err != nil {
		t.Fatal(err)
	}
	private, refresh := rand.Text(), rand.Text()
	body, _ := json.Marshal(map[string]string{"password": private, "refresh_token": refresh})
	if err := os.WriteFile(filepath.Join(account, "credentials.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	steps := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		if r.Method == "POST" {
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
		}
		if r.URL.Path == "/api/signin" {
			if in["password"] != private || in["email"] != "user@example.org" {
				t.Error("wrong initial request")
			}
		} else if r.URL.Path != "/api/signin/"+id || r.Method == "POST" && in["value"] != "123456" {
			t.Error("unexpected followup")
		}
		select {
		case step := <-steps:
			json.NewEncoder(w).Encode(map[string]string{"id": id, "step": step, "account_id": "abcd1234abcd", "message": private, "captcha": "data:image/png;base64,QQ=="})
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	cleaned := 0
	launch := func(context.Context) (string, *http.Client, string, func(), error) {
		return dir, srv.Client(), srv.URL, func() { cleaned++ }, nil
	}
	run := func(a ProviderLogin, want string) {
		t.Helper()
		text, err := m.firefoxLogin(t.Context(), owner, a, i, false, launch)
		if err != nil || !strings.Contains(text, want) || strings.Contains(text, private) || strings.Contains(text, refresh) {
			t.Fatal("unexpected or unsafe response", err)
		}
	}
	start := ProviderLogin{Email: "user@example.org", Password: private}
	poll := ProviderLogin{ID: id}
	steps <- "working"
	run(start, "working")
	if _, err = m.firefoxLogin(t.Context(), [32]byte{2}, poll, i, false, launch); err == nil {
		t.Fatal("another session read the challenge")
	}
	if _, err = m.firefoxLogin(t.Context(), owner, poll, i, true, launch); err == nil {
		t.Fatal("saved before authorization")
	}
	for _, step := range []string{"need_totp", "need_email_code", "need_unblock_code", "need_email_link", "need_captcha"} {
		steps <- step
		run(poll, step)
		steps <- "working"
		run(ProviderLogin{ID: id, Answer: "123456"}, "working")
	}
	steps <- "done"
	run(poll, "done")
	profile := m.firefox.current.profile
	if cleaned != 1 || !strings.Contains(profile, refresh) || strings.Contains(profile, private) {
		t.Fatal("credential minimization failed")
	}
	if fixtures := os.Getenv("ARMAN24"); fixtures != "" && len(drivers["firefox"].Releases) > 0 {
		dnsTestInstall(t, m, filepath.Join(fixtures, i.Version), i)
		if _, err = m.firefoxLogin(t.Context(), owner, poll, i, true, launch); err != nil {
			t.Fatal(err)
		}
		if i.Options["profile"] != "" || m.instances[i.Name].Options["profile"] != profile {
			t.Fatal("incorrect persistence")
		}
		snapshot, _ := json.Marshal(m.Snapshot())
		if strings.Contains(string(snapshot), refresh) || strings.Contains(string(snapshot), private) {
			t.Fatal("public snapshot leak")
		}
	} else {
		run(ProviderLogin{ID: id, Cancel: true}, "")
	}
	if _, err = m.firefoxLogin(t.Context(), owner, poll, i, true, launch); err == nil {
		t.Fatal("replayed sign-in")
	}
	steps <- "working"
	run(start, "working")
	run(ProviderLogin{ID: id, Cancel: true}, "")
	steps <- "failed"
	if resp, err := m.firefoxLogin(t.Context(), owner, start, i, false, launch); err == nil || strings.Contains(resp+err.Error(), private) || cleaned != 3 {
		t.Fatal("failure handling")
	}
	steps <- "working"
	run(start, "working")
	if _, err = m.firefoxLogin(t.Context(), [32]byte{2}, start, i, false, launch); err == nil || cleaned != 3 {
		t.Fatal("another admin replaced a pending sign-in")
	}
	steps <- "working"
	run(start, "working")
	if cleaned != 4 {
		t.Fatal("reloaded page could not start again")
	}
	m.Close()
	if cleaned != 5 {
		t.Fatal("shutdown left helper active")
	}
}

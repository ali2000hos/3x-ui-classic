package coremgr

import (
	"crypto/rand"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func gostTunnelInstances(t *testing.T, target string) (Instance, Instance, Instance) {
	secret := rand.Text()
	id := uuid.NewString()
	instance := func(mode string) Instance {
		return Instance{Kind: "gost", Name: mode, AutoRestart: true, Port: gostTestPort(t), Version: "v3.3.3", Options: map[string]string{"mode": mode, "username": "relay", "password": secret}}
	}
	server, bind, front := instance("tunnel-server"), instance("tunnel-bind"), instance("tunnel-connect")
	for _, i := range []Instance{bind, front} {
		i.Options["tunnelID"] = id
		i.Options["peer"] = addr(server)
	}
	bind.Options["targets"] = target
	return server, bind, front
}
func TestGostTunnelGuardrails(t *testing.T) {
	server, bind, front := gostTunnelInstances(t, "localhost:8080")
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.gostTunnelDependencies(bind, "create") == nil {
		t.Fatal("missing peer")
	}
	m.instances[server.Name] = server
	if m.gostTunnelDependencies(front, "create") == nil {
		t.Fatal("missing binding")
	}
	m.instances[bind.Name] = bind
	for _, i := range []Instance{server, bind, front} {
		if err := validateGost(i); err != nil {
			t.Fatal(err)
		}
		bad := i
		bad.Options = maps.Clone(i.Options)
		bad.Options["password"] = ""
		if validateGost(bad) == nil {
			t.Fatal("anonymous", i.Name)
		}
	}
	for _, raw := range []string{"", "invalid", uuid.Nil.String()} {
		bad := front
		bad.Options = maps.Clone(front.Options)
		bad.Options["tunnelID"] = raw
		if validateGost(bad) == nil {
			t.Fatal("invalid tunnel ID", raw)
		}
	}
	if m.gostTunnelDependencies(front, "start") == nil || m.gostTunnelDependencies(server, "delete") == nil {
		t.Fatal("dependency guard")
	}
	front.Options["password"] = rand.Text()
	if m.gostTunnelDependencies(front, "create") == nil {
		t.Fatal("mismatched secrets")
	}
}
func TestGostTunnelTransfer(t *testing.T) {
	if os.Getenv("GOST22") == "" {
		t.Skip("requires GOST22 archives")
	}
	for _, release := range drivers["gost"].Releases {
		t.Run(release.Version, func(t *testing.T) { gostTunnelTransfer(t, release) })
	}
}

func gostTunnelTransfer(t *testing.T, release Release) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	bin := gostInstallTest(t, m, release)
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
	defer dst.Close()
	server, bind, front := gostTunnelInstances(t, dst.Listener.Addr().String())
	server.Version, bind.Version, front.Version = release.Version, release.Version, release.Version
	action := func(a string, i Instance) {
		t.Helper()
		if _, e := m.ConfirmedAction(a, i, true); e != nil {
			t.Fatal(a, i.Name, e)
		}
	}
	for _, i := range []Instance{server, bind, front} {
		preview, e := m.GostPreview(i)
		if e != nil || strings.Contains(preview, i.Options["password"]) {
			t.Fatal("unsafe preview", e)
		}
		action("create", i)
		action("start", i)
	}
	client := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	request := func(i Instance) bool {
		payload := rand.Text()
		res, e := client.Post("http://"+addr(i), "text/plain", strings.NewReader(payload))
		if e != nil {
			return false
		}
		defer res.Body.Close()
		got, e := io.ReadAll(res.Body)
		return e == nil && string(got) == payload
	}
	await := func() {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end); {
			if request(front) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("tunnel transfer failed")
	}
	await()
	for _, i := range []Instance{server, bind} {
		if _, e := m.Action("stop", i); e == nil {
			t.Fatal("allowed stop despite active dependent")
		}
	}
	for _, key := range []string{"password", "tunnelID"} {
		bad := front
		bad.Options = maps.Clone(front.Options)
		bad.Options[key] = uuid.NewString()
		bad.Port = gostTestPort(t)
		spec, e := prepareGost(bad, t.TempDir(), "")
		if e != nil {
			t.Fatal(e)
		}
		gostLaunchTest(t, bin, spec.Args...)
		for end := time.Now().Add(3 * time.Second); ; {
			conn, err := net.DialTimeout("tcp", addr(bad), 200*time.Millisecond)
			if err == nil {
				conn.Close()
				break
			}
			if time.Now().After(end) {
				t.Fatal("negative control did not start", err)
			}
			time.Sleep(40 * time.Millisecond)
		}
		if request(bad) {
			t.Fatal("accepted wrong", key)
		}
	}
	relay := m.jobs[server.Name]
	if e := relay.cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	select {
	case <-relay.done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not exit")
	}
	m.Tick()
	if m.jobs[bind.Name].alive() || m.jobs[front.Name].alive() {
		t.Fatal("dependent did not stop on relay failure")
	}
	relay.retry = time.Time{}
	m.Tick()
	m.Tick()
	m.Tick()
	await()
	for _, i := range []Instance{front, bind, server} {
		action("stop", i)
		action("delete", i)
	}
}

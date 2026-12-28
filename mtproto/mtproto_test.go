package mtproto

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/op/go-logging"
)

func TestMain(m *testing.M) {
	logger.InitLogger(logging.CRITICAL)
	os.Exit(m.Run())
}

const secret = "ee00112233445566778899aabbccddeeff6578616d706c652e636f6d"

func TestFromInbound(t *testing.T) {
	inbound := &model.Inbound{Id: 3, Tag: "inbound-443", Port: 443, Protocol: model.MTProto, Settings: `{"clients":[
		{"id":"` + secret + `","email":"a","enable":true},
		{"id":"` + secret + `","email":"off","enable":false},
		{"id":"` + secret + `","email":"spent","enable":true},
		{"id":"not-a-secret","email":"bad","enable":true}]}`}
	inst, ok := FromInbound(inbound, func(email string) bool { return email != "spent" })
	if !ok || len(inst.Secrets) != 1 || inst.Secrets["a"] != secret || inst.SocksPort != 0 {
		t.Fatalf("unexpected instance %+v %v", inst, ok)
	}
	if !inbound.OutsideXray() {
		t.Fatal("a direct inbound must be left out of the core's config")
	}
	text := inst.config(1000, "token")
	for _, want := range []string{`bind-to = "0.0.0.0:443"`, "require-sni-match = true", "[secrets]\n\"a\" = \"" + secret + `"`} {
		if !strings.Contains(text, want) {
			t.Errorf("config is missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "[network]") {
		t.Error("a direct inbound got a proxy")
	}
	if _, ok := FromInbound(inbound, func(string) bool { return false }); ok {
		t.Error("an inbound with nobody to serve must not run")
	}

	inbound.Settings = `{"routeThroughXray":true,"routeXrayPort":2000,"clients":[{"id":"` + secret + `","email":"a","enable":true}]}`
	inst, _ = FromInbound(inbound, func(string) bool { return true })
	if !strings.Contains(inst.config(1000, "token"), `proxies = ["socks5://127.0.0.1:2000"]`) {
		t.Error("a routed inbound does not use the core")
	}
	bridge := inbound.GenXrayInboundConfig()
	if inbound.OutsideXray() || bridge.Protocol != "socks" || bridge.Port != 2000 || bridge.Tag != "inbound-443" || string(bridge.Listen) != `"127.0.0.1"` {
		t.Errorf("unexpected bridge %+v", bridge)
	}
}

func TestCollect(t *testing.T) {
	stats := `{"users":{"a":{"bytes_in":10,"bytes_out":20,"active_ips":["1.2.3.4","127.0.0.1"]}}}`
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(stats))
	}))
	defer api.Close()
	address, _ := url.Parse(api.URL)
	port, _ := strconv.Atoi(address.Port())
	m := &Manager{procs: map[int]*managed{1: {inst: Instance{Tag: "t"}, apiPort: port, apiToken: "token", last: map[string][2]int64{}}}}

	clients, inbounds := m.Collect()
	if len(clients) != 1 || clients[0].Up != 10 || clients[0].Down != 20 || len(inbounds) != 1 || inbounds[0].Up != 10 {
		t.Fatalf("first sample: %v %v", clients, inbounds)
	}
	ips := m.ClientIPs()
	if len(ips["a"]) != 1 || ips["a"]["1.2.3.4"] == 0 {
		t.Fatalf("addresses: %v", ips)
	}
	stats = `{"users":{"a":{"bytes_in":15,"bytes_out":20}}}`
	clients, _ = m.Collect()
	if len(clients) != 1 || clients[0].Up != 5 || clients[0].Down != 0 {
		t.Fatalf("second sample: %v", clients)
	}
}

func TestReconcile(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "mtg")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nsleep 30\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	m := &Manager{procs: map[int]*managed{}}
	defer m.StopAll()
	inst := Instance{Id: 1, Port: 443, Secrets: map[string]string{"a": secret}}
	m.Reconcile(binary, []Instance{inst})
	first := m.procs[1]
	if first == nil || !first.proc.Running() {
		t.Fatal("not started")
	}
	m.Reconcile(binary, []Instance{inst})
	if m.procs[1] != first {
		t.Fatal("restarted without a change")
	}
	inst.Port = 8443
	m.Reconcile(binary, []Instance{inst})
	if m.procs[1] == first || first.proc.Running() {
		t.Fatal("a new port needs a new process")
	}
	m.Reconcile(binary, nil)
	if len(m.procs) != 0 {
		t.Fatal("not stopped")
	}
	m.StopAll()
	m.Reconcile(binary, []Instance{inst})
	if len(m.procs) != 0 {
		t.Fatal("started after StopAll")
	}
}

func TestReleaseFor(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64", "arm", "386", "s390x"} {
		release, ok := ReleaseFor("linux", arch)
		if !ok || len(release.SHA256) != 64 {
			t.Errorf("no release for linux/%s", arch)
		}
	}
	if _, ok := ReleaseFor("darwin", "arm64"); ok {
		t.Error("there is no macOS build")
	}
}

func TestCleanupAfterStartFailure(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{procs: map[int]*managed{}}
	err := m.ensureLocked(filepath.Join(dir, "missing"), Instance{Id: 1, Port: 443, Secrets: map[string]string{"a": secret}})
	if err == nil {
		t.Fatal("missing binary was started")
	}
	if _, err := os.Stat(configPath(dir, 1)); !os.IsNotExist(err) {
		t.Fatal("left secrets on disk")
	}
}

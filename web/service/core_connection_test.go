package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mymmrac/telego"
)

func TestConnectionLifecycleAndXrayGuard(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", root)
	if err := database.InitDB(filepath.Join(root, "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	dir := filepath.Join(root, "cores")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "instances.json"), []byte(`[{"Name":"sample","Kind":"tor","Version":"system","Port":1081}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := OpenCores(); err != nil {
		t.Fatal(err)
	}
	defer StopCores()
	st, err := CoreStatus()
	if err != nil || st.Connection.Config.Enabled || st.Connection.Config.Monitor {
		t.Fatal("not opt-in", err)
	}
	if _, err = os.Stat(filepath.Join(dir, "connection.json")); !os.IsNotExist(err) {
		t.Fatal("implicit write")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := st.Connection.Config
	cfg.Port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg.Enabled = true
	cfg.Candidates = []string{"sample"}
	cfg.Preferred = "sample"
	cmd := CoreCommand{Action: "connection", Connection: &cfg}
	if _, err = cmd.Run(t.Context()); err == nil {
		t.Fatal("missing confirmation")
	}
	cmd.Confirm = true
	if _, err = cmd.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err = OpenCores(); err != nil {
		t.Fatal(err)
	}
	st, err = CoreStatus()
	if err != nil || !st.Connection.Config.Enabled || st.Connection.Config.Port != cfg.Port || st.Connection.Config.Preferred != "sample" || st.Connection.Error != "" {
		t.Fatal("failed to restore listener", st.Connection, err)
	}
	stale := cfg
	stale.Port++
	for _, settings := range []string{`{"address":"127.0.0.1","port":%d}`, `{"servers":[{"address":"127.0.0.1","port":%d}]}`} {
		linked := fmt.Sprintf(`{"outbounds":[{"protocol":"socks","tag":"smart-connection","settings":`+settings+`}]}`, cfg.Port)
		if err := checkConnectionOutbound(linked, cfg); err != nil {
			t.Fatal(err)
		}
		if err := checkConnectionOutbound(linked, stale); err == nil {
			t.Fatal("stale draft accepted")
		}
	}
	var s SettingService
	if err = s.setString("xrayTemplateConfig", `{"xraySetting":{"outbounds":[{"tag":"smart-connection"}]}}`); err != nil {
		t.Fatal(err)
	}
	cfg.Enabled = false
	if _, err = cmd.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "smart-connection") {
		t.Fatal("detached a referenced listener", err)
	}
	if err = s.setString("xrayTemplateConfig", `{"outbounds":[]}`); err != nil {
		t.Fatal(err)
	}
	if _, err = cmd.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 12 {
			CheckCores()
			_, _ = CoreStatus()
		}
	})
	StopCores()
	wg.Wait()
	if _, err = CoreStatus(); err == nil {
		t.Fatal("unexpected active manager")
	}
}

func TestConnectionTelegramAdminTopic(t *testing.T) {
	received := make(chan telego.SendMessageParams, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m telego.SendMessageParams
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			t.Error(err)
		}
		received <- m
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	defer srv.Close()
	client, err := telego.NewBot("123456789:"+strings.Repeat("x", 35), telego.WithAPIServer(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	tgBotMutex.Lock()
	oldClient, oldIDs, oldTopics, running := bot, adminIds, adminTopics, isRunning
	bot, adminIds, adminTopics, isRunning = client, []int64{123}, map[int64]int{123: 17}, true
	tgBotMutex.Unlock()
	defer func() {
		tgBotMutex.Lock()
		bot, adminIds, adminTopics, isRunning = oldClient, oldIDs, oldTopics, running
		tgBotMutex.Unlock()
	}()
	connectionNotice("a", "a", "unchanged")
	connectionNotice("a", "b", "recovery")
	select {
	case msg := <-received:
		if msg.ChatID.ID != 123 || msg.MessageThreadID != 17 || !strings.Contains(msg.Text, "a → b") || !strings.Contains(msg.Text, "recovery") {
			t.Fatal("unexpected alert", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no local notification")
	}
}

func TestDNSTunnelCannotLeadToPanel(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	target := func(port string) error {
		return refusePanelTarget(coremgr.Instance{Options: map[string]string{"targetPort": port}})
	}
	t.Setenv("XUI_PORT", "8443")
	for _, port := range []string{"2053", "8443", "2096", "62789", "11111"} { // panel, subscription, Xray API, metrics
		if err := target(port); !errors.Is(err, ErrPanelTarget) {
			t.Error(port, err)
		}
	}
	for _, port := range []string{"", "22", "1080"} {
		if err := target(port); err != nil {
			t.Error(port, err)
		}
	}
}

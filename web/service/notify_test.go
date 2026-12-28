package service

import (
	"bufio"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
)

func notifyTestDB(t *testing.T, settings map[string]string) *SettingService {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })
	s := &SettingService{}
	for key, value := range settings {
		if err := s.saveSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestNotifyChannelSelection(t *testing.T) {
	notifyTestDB(t, map[string]string{"smtpHost": "mail.example.com", "smtpTo": "a@example.com"})
	if ChannelsListen(EventLogin) {
		t.Fatal("no event is selected by default")
	}
	var s SettingService
	_ = s.saveSetting("smtpEvents", "cpu,login")
	if !ChannelsListen(EventLogin) || ChannelsListen(EventMemory) {
		t.Fatal("only selected events are wanted")
	}
	_ = s.saveSetting("smtpTo", "")
	if ChannelsListen(EventLogin) {
		t.Fatal("a channel without a recipient is off")
	}
}

func TestPlainTextAndRateLimit(t *testing.T) {
	if got := plainText("<b>a</b>\r\n<code>x &lt; y</code> <tg-spoiler>z</tg-spoiler> 1 < 2"); got != "a\nx < y z 1 < 2" {
		t.Fatalf("plain text: %q", got)
	}
	now := time.Now()
	if !allowNotify("test/cpu", EventCPU, now) || allowNotify("test/cpu", EventCPU, now.Add(time.Minute)) {
		t.Fatal("cpu alerts are once per window")
	}
	if !allowNotify("test/cpu", EventCPU, now.Add(11*time.Minute)) {
		t.Fatal("the window passes")
	}
}

func TestSendEmail(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	data := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reply := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
		reply("220 test")
		reader, body, inData := bufio.NewReader(conn), "", false
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case inData && line == ".\r\n":
				inData = false
				data <- body
				reply("250 ok")
			case inData:
				body += line
			case strings.HasPrefix(line, "DATA"):
				inData = true
				reply("354 go")
			case strings.HasPrefix(line, "QUIT"):
				reply("221 bye")
				return
			default:
				reply("250 ok")
			}
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	s := notifyTestDB(t, map[string]string{
		"smtpHost": "127.0.0.1", "smtpPort": port, "smtpEncryption": "none",
		"smtpFrom": "panel@example.com", "smtpTo": "a@example.com, b@example.com",
	})
	if err := sendEmail(s, "subject\r\nBcc: x@example.com", "one\ntwo"); err != nil {
		t.Fatal(err)
	}
	got := <-data
	if !strings.Contains(got, "one\r\ntwo\r\n") || strings.Contains(got, "\r\nBcc:") {
		t.Fatalf("message: %q", got)
	}
}

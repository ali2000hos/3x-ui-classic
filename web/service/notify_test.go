package service

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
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

// fakeSMTP speaks enough SMTP for one session, without STARTTLS, and hands over
// the message it was given.
func fakeSMTP(t *testing.T) (port string, data chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	data = make(chan string, 1)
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
			case strings.HasPrefix(line, "STARTTLS"):
				reply("502 not supported")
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
	_, port, _ = net.SplitHostPort(listener.Addr().String())
	return port, data
}

func TestSendEmail(t *testing.T) {
	port, data := fakeSMTP(t)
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

	// an empty or unknown mode must not fall back to clear text
	port, data = fakeSMTP(t)
	_ = s.saveSetting("smtpPort", port)
	_ = s.saveSetting("smtpEncryption", "")
	if err := sendEmail(s, "subject", "secret"); err == nil || len(data) != 0 {
		t.Fatal("sent without encryption:", err)
	}
}

func TestSendWebhook(t *testing.T) {
	var got map[string]string
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(status)
	}))
	defer server.Close()
	s := notifyTestDB(t, map[string]string{"webhookUrl": server.URL + "/hook?key=secret"})

	if err := sendWebhook(s, "title", "body"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal("a private address is refused, without quoting the URL:", err)
	}
	defer func(old func() http.RoundTripper) { notifyTransport = old }(notifyTransport)
	notifyTransport = func() http.RoundTripper { return http.DefaultTransport }
	if err := sendWebhook(s, "title", "body"); err != nil {
		t.Fatal(err)
	}
	if got["title"] != "title" || got["text"] != "body" {
		t.Fatal("payload:", got)
	}
	status = http.StatusFound
	if err := sendWebhook(s, "title", "body"); err == nil {
		t.Fatal("redirects are not followed")
	}
	if cutText("aé", 2) != "a" {
		t.Fatal("cut inside a character")
	}
}

func TestSendDiscord(t *testing.T) {
	var auth, path string
	var got struct {
		Content string
		Mention map[string][]string `json:"allowed_mentions"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer server.Close()
	defer func(api string) { discordAPI = api }(discordAPI)
	discordAPI = server.URL
	s := notifyTestDB(t, map[string]string{"discordBotToken": "tok", "discordChannelId": "../x"})
	if err := sendDiscord(s, "title", "@everyone"); err == nil {
		t.Fatal("the channel ID goes into the path, it must be a number")
	}
	_ = s.saveSetting("discordChannelId", "42")
	if err := sendDiscord(s, "title", "@everyone"); err != nil {
		t.Fatal(err)
	}
	if auth != "Bot tok" || path != "/channels/42/messages" || got.Content != "title\n@everyone" || got.Mention["parse"] == nil {
		t.Fatal(auth, path, got)
	}
}

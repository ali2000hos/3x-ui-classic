package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// wecomHost is the group robot of WeCom, which wants its own message shape.
const wecomHost = "qyapi.weixin.qq.com"

// notifyTransport reaches public addresses only; a variable for tests.
var notifyTransport = ssrfSafeTransport

// postJSON sends one message and returns the start of the answer. The error
// never carries the URL, which holds the secret of a webhook.
func postJSON(transport http.RoundTripper, endpoint string, header map[string]string, body any) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "3x-ui")
	req.Close = true // a new transport per webhook call must not keep connections
	for key, value := range header {
		req.Header.Set(key, value)
	}
	client := &http.Client{
		Timeout:       15 * time.Second,
		Transport:     externalTransport(transport),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, common.NewError("unexpected status", resp.Status)
	}
	return answer, nil
}

// cutText keeps text within limit bytes without splitting a character.
func cutText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
}

// sendWebhook posts to a WeCom group robot, or to any other URL as plain JSON.
func sendWebhook(s *SettingService, subject, text string) error {
	endpoint, err := s.getString("webhookUrl")
	if err != nil {
		return err
	}
	endpoint = strings.TrimSpace(endpoint)
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return errors.New("the webhook URL must start with http:// or https://")
	}
	if parsed.Hostname() != wecomHost {
		host, _ := os.Hostname()
		_, err = postJSON(notifyTransport(), endpoint, nil, map[string]string{
			"title": subject, "text": text, "hostname": host, "time": time.Now().UTC().Format(time.RFC3339),
		})
		return err
	}
	answer, err := postJSON(notifyTransport(), endpoint, nil, map[string]any{
		"msgtype": "text",
		"text":    map[string]string{"content": cutText(subject+"\n"+text, 2048)},
	})
	if err != nil {
		return err
	}
	// WeCom reports failure inside a 200 answer
	var result struct {
		Errcode *int `json:"errcode"`
	}
	if json.Unmarshal(answer, &result) != nil || result.Errcode == nil || *result.Errcode != 0 {
		return errors.New("WeCom refused the message")
	}
	return nil
}

// discordAPI is a variable for tests.
var discordAPI = "https://discord.com/api/v10"

// discordTransport follows the panel outbound: the host is fixed, so no address
// guard is needed. A variable for tests.
var discordTransport http.RoundTripper = egressTransport

// sendDiscord posts to a channel as the configured bot. Only sending is needed,
// so there is no gateway connection and no command handling.
func sendDiscord(s *SettingService, subject, text string) error {
	token, err := s.getString("discordBotToken")
	if err != nil {
		return err
	}
	channel, err := s.getString("discordChannelId")
	if err != nil {
		return err
	}
	channel = strings.TrimSpace(channel)
	if _, err := strconv.ParseUint(channel, 10, 64); err != nil {
		return errors.New("the Discord channel ID must be a number")
	}
	for _, part := range splitMessage(subject+"\n"+text, 2000) {
		// splitMessage keeps an oversized single line whole, Discord refuses it
		_, err := postJSON(discordTransport, discordAPI+"/channels/"+channel+"/messages",
			map[string]string{"Authorization": "Bot " + strings.TrimSpace(token)},
			// a user name in an alert must not ping anyone
			map[string]any{"content": cutText(part, 2000), "allowed_mentions": map[string]any{"parse": []string{}}})
		if err != nil {
			return err
		}
	}
	return nil
}

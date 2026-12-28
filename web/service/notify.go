// The shared way out for panel alerts: Telegram admins plus any other channel
// that has been configured and has the event selected.
package service

import (
	"html"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

// Events a channel can select.
const (
	EventLogin    = "login"
	EventCPU      = "cpu"
	EventMemory   = "memory"
	EventReport   = "report"
	EventTraffic  = "traffic"
	EventOutbound = "outbound"
)

type notifyChannel struct {
	name     string
	events   string   // setting holding the selected events, comma separated
	required []string // settings that must all be set for the channel to be on
	send     func(s *SettingService, subject, text string) error
}

var notifyChannels = []notifyChannel{
	{name: "email", events: "smtpEvents", required: []string{"smtpHost", "smtpTo"}, send: sendEmail},
	{name: "webhook", events: "webhookEvents", required: []string{"webhookUrl"}, send: sendWebhook},
	{name: "discord", events: "discordEvents", required: []string{"discordBotToken", "discordChannelId"}, send: sendDiscord},
}

// listening is true when the channel is configured and wants this event.
func (c *notifyChannel) listening(s *SettingService, event string) bool {
	for _, key := range c.required {
		if value, err := s.getString(key); err != nil || strings.TrimSpace(value) == "" {
			return false
		}
	}
	selected, err := s.getString(c.events)
	return err == nil && slices.Contains(strings.Split(selected, ","), event)
}

// ChannelsListen reports whether any channel besides Telegram wants the event.
func ChannelsListen(event string) bool {
	var s SettingService
	return slices.ContainsFunc(notifyChannels, func(c notifyChannel) bool { return c.listening(&s, event) })
}

// Notify sends an alert to the Telegram admins, when the bot runs, and to the
// other channels. msg is Telegram HTML.
func Notify(event, msg string) {
	NotifyChannels(event, msg)
	var t Tgbot
	t.SendMsgToTgbotAdmins(msg)
}

var (
	notifyMu    sync.Mutex
	notifySent  = map[string][]time.Time{}
	notifySlots = make(chan struct{}, 8)
)

// allowNotify caps one kind of alert on one channel: CPU alerts repeat every few
// seconds and failed logins are attacker-driven, either would fill a mailbox.
func allowNotify(key, event string, now time.Time) bool {
	limit, window := 20, 10*time.Minute
	if event == EventCPU {
		limit = 1
	}
	notifyMu.Lock()
	defer notifyMu.Unlock()
	recent := slices.DeleteFunc(notifySent[key], func(at time.Time) bool { return now.Sub(at) >= window })
	allowed := len(recent) < limit
	if allowed {
		recent = append(recent, now)
	}
	notifySent[key] = recent
	return allowed
}

var htmlTag = regexp.MustCompile(`</?[a-zA-Z][^<>]*>`)

// plainText turns Telegram HTML into what a mailbox or a webhook can show.
func plainText(msg string) string {
	msg = html.UnescapeString(htmlTag.ReplaceAllString(msg, ""))
	return strings.TrimSpace(strings.ReplaceAll(msg, "\r\n", "\n"))
}

// NotifyChannels sends an alert to every channel besides Telegram that wants it,
// without waiting for delivery.
func NotifyChannels(event, msg string) {
	var s SettingService
	for _, channel := range notifyChannels {
		if !channel.listening(&s, event) {
			continue
		}
		if !allowNotify(channel.name+"/"+event, event, time.Now()) {
			logger.Debug("notification rate limit reached:", channel.name, event)
			continue
		}
		select {
		case notifySlots <- struct{}{}:
		default:
			logger.Warning("too many notifications in flight, dropping one for", channel.name)
			continue
		}
		go func() {
			defer func() { <-notifySlots }()
			host, _ := os.Hostname()
			if err := channel.send(&s, "3x-ui "+host+": "+event, plainText(msg)); err != nil {
				logger.Warning("send", channel.name, "notification:", err)
			}
		}()
	}
}

// notifyLoginChannels leaves out the password that the Telegram message carries:
// mail and webhooks are stored by third parties.
func (t *Tgbot) notifyLoginChannels(username, ip, at string, status LoginStatus) {
	if !ChannelsListen(EventLogin) {
		return
	}
	t.SetHostname()
	key := "tgbot.messages.loginSuccess"
	if status == LoginFail {
		key = "tgbot.messages.loginFailed"
	}
	NotifyChannels(EventLogin, t.I18nBot(key)+
		t.I18nBot("tgbot.messages.hostname", "Hostname=="+hostname)+
		t.I18nBot("tgbot.messages.username", "Username=="+username)+
		t.I18nBot("tgbot.messages.ip", "IP=="+ip)+
		t.I18nBot("tgbot.messages.time", "Time=="+at))
}

func (t *Tgbot) sendChannelReport() {
	if !ChannelsListen(EventReport) {
		return
	}
	t.SetHostname()
	NotifyChannels(EventReport, t.prepareServerUsageInfo())
}

// GetTrafficAlertRule returns the traffic alert: more than limitMB within
// minutes. A limit of 0 turns it off.
func (s *SettingService) GetTrafficAlertRule() (limitMB, minutes int, err error) {
	if limitMB, err = s.getInt("trafficAlertMB"); err != nil {
		return 0, 0, err
	}
	minutes, err = s.getInt("trafficAlertMinutes")
	if err != nil || minutes <= 0 {
		minutes = 60
	}
	return limitMB, minutes, nil
}

// GetOutboundDownThreshold returns how many failed probes in a row make an
// outbound down, 0 turns the alert off.
func (s *SettingService) GetOutboundDownThreshold() (int, error) {
	return s.getInt("outboundDownThreshold")
}

package service

import (
	"context"
	"encoding/base64"
	"errors"
	"html"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/mymmrac/telego"
)

var errNoTraffic = errors.New("client has no traffic record")

type inviteOutcome int

const (
	inviteInvalid inviteOutcome = iota // unknown token, or somebody else's
	inviteAlreadyOwned
	inviteBound
)

// GetTgBotInvite reports whether clients may link their Telegram account by invite link.
func (s *SettingService) GetTgBotInvite() (bool, error) {
	return s.getBool("tgBotInvite")
}

// Telegram accepts only A-Za-z0-9_- in a start payload, at most 64 characters,
// while a subId may hold anything, so it travels as base64url.
func encodeInvitePayload(subID string) (string, bool) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(subID))
	return payload, subID != "" && len(payload) <= 64
}

func decodeInvitePayload(payload string) (string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(payload))
	if err != nil || len(raw) == 0 {
		return "", false
	}
	return string(raw), true
}

// claims run on concurrent handlers: a second claimant must see the first binding
var inviteClaimMu sync.Mutex

// A client's subId is its invite token: whoever holds it can already fetch the
// subscription. One subscription can span several clients, and it is claimable
// only when no part of it belongs to someone else, so the link works once.
func (t *Tgbot) claimInvite(subID string, fromID int64) (inviteOutcome, []string, error) {
	inviteClaimMu.Lock()
	defer inviteClaimMu.Unlock()

	inbounds, err := t.inboundService.GetAllInbounds()
	if err != nil {
		return inviteInvalid, nil, err
	}
	var owned []model.Client
	for _, inbound := range inbounds {
		clients, err := t.inboundService.GetClients(inbound)
		if err != nil {
			continue
		}
		for _, client := range clients {
			if subID != "" && client.SubID == subID {
				if client.TgID != 0 && client.TgID != fromID {
					return inviteInvalid, nil, nil
				}
				owned = append(owned, client)
			}
		}
	}
	if len(owned) == 0 || fromID <= 0 {
		return inviteInvalid, nil, nil
	}

	var emails []string
	var bound []int
	outcome := inviteAlreadyOwned
	for _, client := range owned {
		emails = append(emails, client.Email)
		if client.TgID != 0 {
			continue
		}
		traffic, err := t.inboundService.GetClientTrafficByEmail(client.Email)
		if err == nil && traffic == nil {
			err = errNoTraffic
		}
		if err == nil {
			err = t.setClientTgID(traffic.Id, fromID)
		}
		if err != nil {
			for _, trafficID := range bound { // never leave half a subscription bound
				if undoErr := t.setClientTgID(trafficID, 0); undoErr != nil {
					logger.Warning("undo partial invite binding:", undoErr)
				}
			}
			return inviteInvalid, nil, err
		}
		bound = append(bound, traffic.Id)
		outcome = inviteBound
	}
	return outcome, emails, nil
}

func (t *Tgbot) setClientTgID(trafficID int, tgID int64) error {
	needRestart, err := t.inboundService.SetClientTelegramUserID(trafficID, tgID)
	if needRestart {
		t.xrayService.SetToNeedRestart()
	}
	return err
}

var (
	inviteAttemptsMu sync.Mutex
	inviteAttempts   = map[int64][]time.Time{}
)

const (
	inviteAttemptLimit  = 5
	inviteAttemptWindow = time.Hour
)

// countInviteAttempt caps claims per Telegram account, since a subId may be
// short or readable. It returns the number of attempts in the last hour.
func countInviteAttempt(fromID int64, now time.Time) int {
	inviteAttemptsMu.Lock()
	defer inviteAttemptsMu.Unlock()
	for id, at := range inviteAttempts {
		if now.Sub(at[len(at)-1]) >= inviteAttemptWindow {
			delete(inviteAttempts, id)
		}
	}
	var recent []time.Time
	for _, at := range inviteAttempts[fromID] {
		if now.Sub(at) < inviteAttemptWindow {
			recent = append(recent, at)
		}
	}
	// no need to remember more than shows that the limit is passed
	if len(recent) <= inviteAttemptLimit+1 {
		recent = append(recent, now)
	}
	inviteAttempts[fromID] = recent
	return len(recent)
}

// acceptInvite handles "/start <payload>" from a client in a private chat.
func (t *Tgbot) acceptInvite(message *telego.Message, payload string) {
	if on, err := t.settingService.GetTgBotInvite(); err != nil || !on || message.From == nil || message.Chat.Type != telego.ChatTypePrivate {
		return
	}
	chatID := message.Chat.ID
	if attempts := countInviteAttempt(message.From.ID, time.Now()); attempts > inviteAttemptLimit {
		if attempts == inviteAttemptLimit+1 {
			t.SendMsgToTgbotAdmins(t.I18nBot("tgbot.messages.inviteRateLimitedAdmin",
				"User=="+html.EscapeString(message.From.FirstName),
				"ID=="+strconv.FormatInt(message.From.ID, 10),
				"Limit=="+strconv.Itoa(inviteAttemptLimit)))
		}
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.inviteRateLimited"))
		return
	}
	subID, ok := decodeInvitePayload(payload)
	outcome, emails := inviteInvalid, []string(nil)
	if ok {
		var err error
		if outcome, emails, err = t.claimInvite(subID, message.From.ID); err != nil {
			logger.Warning("invite binding failed:", err)
			t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.answers.errorOperation"))
			return
		}
	}
	// unknown and claimed tokens get one reply, so a subId cannot be probed
	if outcome == inviteInvalid {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.inviteInvalid"))
		return
	}
	t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.inviteBound", "Email=="+html.EscapeString(strings.Join(emails, ", "))))
}

// sendInviteLink gives an admin the link that binds a client to Telegram.
func (t *Tgbot) sendInviteLink(chatID int64, email string) {
	_, client, err := t.inboundService.GetClientByEmail(email)
	if err != nil || client == nil {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.noResult"))
		return
	}
	payload, ok := encodeInvitePayload(client.SubID)
	if !ok {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.answers.errorOperation"))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	me, err := bot.GetMe(ctx)
	if err != nil {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.answers.errorOperation"))
		return
	}
	t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.inviteHint")+
		"\r\n<code>https://t.me/"+me.Username+"?start="+payload+"</code>")
}

package service

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/mymmrac/telego"
	ta "github.com/mymmrac/telego/telegoapi"
	tu "github.com/mymmrac/telego/telegoutil"
)

const (
	broadcastAwaiting = "awaiting_broadcast"
	// keeps a run under Telegram's ceiling of about 30 messages a second
	broadcastDelay         = 60 * time.Millisecond
	broadcastFloodRetries  = 5
	broadcastProgressEvery = 25
)

var (
	broadcastRunning atomic.Bool
	broadcastStop    atomic.Bool
	broadcastMu      sync.Mutex
	broadcastDrafts  = map[int64]int{} // admin chat -> message waiting for confirmation
)

// broadcastRecipients returns every Telegram account bound to a client, once.
func (t *Tgbot) broadcastRecipients() ([]int64, error) {
	inbounds, err := t.inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, inbound := range inbounds {
		clients, err := t.inboundService.GetClients(inbound)
		if err != nil {
			continue
		}
		for _, client := range clients {
			if client.TgID > 0 {
				ids = append(ids, client.TgID)
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// askBroadcast starts "/broadcast": the next message of this chat is the content.
func (t *Tgbot) askBroadcast(message *telego.Message) {
	chatID := message.Chat.ID
	if message.Chat.Type != telego.ChatTypePrivate {
		return
	}
	if broadcastRunning.Load() {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.broadcastAlreadyRunning"))
		return
	}
	userStates[chatID] = broadcastAwaiting
	t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.broadcastAskText"))
}

// previewBroadcast asks for confirmation before anything leaves. A message of
// any type is relayed by copying it; of an album only the first item arrives here.
func (t *Tgbot) previewBroadcast(message *telego.Message) {
	chatID := message.Chat.ID
	recipients, err := t.broadcastRecipients()
	if err != nil {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.answers.errorOperation"))
		return
	}
	if len(recipients) == 0 {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.broadcastNoRecipients"))
		return
	}
	broadcastMu.Lock()
	broadcastDrafts[chatID] = message.MessageID
	broadcastMu.Unlock()
	id := strconv.Itoa(message.MessageID)
	t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.broadcastPreview", "Count=="+strconv.Itoa(len(recipients))),
		tu.InlineKeyboard(tu.InlineKeyboardRow(
			tu.InlineKeyboardButton(t.I18nBot("tgbot.buttons.broadcastSend")).WithCallbackData(t.encodeQuery("broadcast_send "+id)),
			tu.InlineKeyboardButton(t.I18nBot("tgbot.buttons.cancel")).WithCallbackData(t.encodeQuery("broadcast_drop "+id)),
		)))
}

// takeBroadcastDraft consumes the draft a button refers to, so a second tap or a
// button of an older preview sends nothing.
func takeBroadcastDraft(chatID int64, id string) (int, bool) {
	broadcastMu.Lock()
	defer broadcastMu.Unlock()
	messageID, ok := broadcastDrafts[chatID]
	if !ok || strconv.Itoa(messageID) != id {
		return 0, false
	}
	delete(broadcastDrafts, chatID)
	return messageID, true
}

func (t *Tgbot) startBroadcast(chatID int64, id string) {
	messageID, ok := takeBroadcastDraft(chatID, id)
	if !ok {
		return
	}
	recipients, err := t.broadcastRecipients()
	if err != nil {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.answers.errorOperation"))
		return
	}
	if !broadcastRunning.CompareAndSwap(false, true) {
		t.SendMsgToTgbot(chatID, t.I18nBot("tgbot.messages.broadcastAlreadyRunning"))
		return
	}
	broadcastStop.Store(false)
	go func() {
		defer broadcastRunning.Store(false)
		defer recoverBotHandler()
		t.runBroadcast(chatID, messageID, recipients, func(to int64) error {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, err := bot.CopyMessage(ctx, &telego.CopyMessageParams{ChatID: tu.ID(to), FromChatID: tu.ID(chatID), MessageID: messageID})
			return err
		})
	}()
}

type broadcastResult struct {
	sent, failed, unreachable, skipped int
}

// deliverBroadcast copies to one recipient after another, waiting as long as
// Telegram asks when it is flooded, until done or stopped.
func (t *Tgbot) deliverBroadcast(recipients []int64, send func(int64) error, pause func(time.Duration), progress func(broadcastResult)) (r broadcastResult) {
	for i, to := range recipients {
		if broadcastStop.Load() || !t.IsRunning() {
			r.skipped = len(recipients) - i
			return r
		}
		err := send(to)
		for retry := 0; retry < broadcastFloodRetries && !broadcastStop.Load(); retry++ {
			var apiErr *ta.Error
			if !errors.As(err, &apiErr) || apiErr.ErrorCode != 429 || apiErr.Parameters == nil {
				break
			}
			pause(time.Duration(apiErr.Parameters.RetryAfter) * time.Second)
			err = send(to)
		}
		var apiErr *ta.Error
		switch {
		case err == nil:
			r.sent++
		case errors.As(err, &apiErr) && (apiErr.ErrorCode == 403 || apiErr.ErrorCode == 400):
			r.failed++
			r.unreachable++ // never started the bot, or blocked it
		default:
			r.failed++
			logger.Warning("broadcast:", err)
		}
		if (i+1)%broadcastProgressEvery == 0 {
			progress(r)
		}
		pause(broadcastDelay)
	}
	return r
}

func (t *Tgbot) runBroadcast(chatID int64, messageID int, recipients []int64, send func(int64) error) {
	start := time.Now()
	total := strconv.Itoa(len(recipients))
	stop := tu.InlineKeyboard(tu.InlineKeyboardRow(tu.InlineKeyboardButton(t.I18nBot("tgbot.buttons.cancel")).
		WithCallbackData(t.encodeQuery("broadcast_stop " + strconv.Itoa(messageID)))))
	text := func(r broadcastResult) string {
		return t.I18nBot("tgbot.messages.broadcastProgress", "Sent=="+strconv.Itoa(r.sent), "Total=="+total, "Failed=="+strconv.Itoa(r.failed))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	status, err := bot.SendMessage(ctx, tu.Message(tu.ID(chatID), text(broadcastResult{})).WithParseMode("HTML").WithReplyMarkup(stop))
	cancel()
	r := t.deliverBroadcast(recipients, send, time.Sleep, func(r broadcastResult) {
		if err == nil {
			t.editMessageTgBot(chatID, status.MessageID, text(r), stop)
		}
	})
	key := "tgbot.messages.broadcastFinished"
	if r.skipped > 0 {
		key = "tgbot.messages.broadcastCanceled"
	}
	summary := t.I18nBot(key, "Total=="+total, "Sent=="+strconv.Itoa(r.sent), "Failed=="+strconv.Itoa(r.failed),
		"Skipped=="+strconv.Itoa(r.skipped), "Time=="+time.Since(start).Round(time.Second).String())
	if r.unreachable > 0 {
		summary += t.I18nBot("tgbot.messages.broadcastUnreachable", "Count=="+strconv.Itoa(r.unreachable))
	}
	t.SendMsgToTgbot(chatID, summary)
}

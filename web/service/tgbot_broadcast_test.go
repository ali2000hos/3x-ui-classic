package service

import (
	"errors"
	"testing"
	"time"

	ta "github.com/mymmrac/telego/telegoapi"
)

func TestBroadcastDelivery(t *testing.T) {
	tgBotMutex.Lock()
	was := isRunning
	isRunning = true
	tgBotMutex.Unlock()
	defer func() {
		tgBotMutex.Lock()
		isRunning = was
		tgBotMutex.Unlock()
		broadcastStop.Store(false)
	}()
	broadcastStop.Store(false)
	flooded := false
	var waited time.Duration
	var bot Tgbot
	got := bot.deliverBroadcast([]int64{1, 2, 3, 4, 5}, func(to int64) error {
		switch {
		case to == 1 && !flooded:
			flooded = true
			return &ta.Error{ErrorCode: 429, Parameters: &ta.ResponseParameters{RetryAfter: 7}}
		case to == 2:
			return &ta.Error{ErrorCode: 403}
		case to == 3:
			broadcastStop.Store(true)
			return errors.New("network")
		}
		return nil
	}, func(d time.Duration) { waited += d }, func(broadcastResult) {})
	if got != (broadcastResult{sent: 1, failed: 2, unreachable: 1, skipped: 2}) || waited < 7*time.Second {
		t.Fatal(got, waited)
	}
	if _, ok := takeBroadcastDraft(1, "5"); ok {
		t.Fatal("no draft")
	}
	broadcastDrafts[1] = 5
	if _, ok := takeBroadcastDraft(1, "4"); ok {
		t.Fatal("an older preview sends nothing")
	}
	if id, ok := takeBroadcastDraft(1, "5"); !ok || id != 5 {
		t.Fatal(id, ok)
	}
	if _, ok := takeBroadcastDraft(1, "5"); ok {
		t.Fatal("only once")
	}
}

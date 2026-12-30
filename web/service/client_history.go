package service

import (
	"encoding/json"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// History is recorded only when the admin turned it on, and keeps this many rows per client.
const (
	clientHistoryKey = "clientHistoryEnable"
	usagePeriodsKept = 50
	clientChangeKept = 100
)

func clientHistoryOn(tx *gorm.DB) bool {
	var setting model.Setting
	err := tx.Where("key = ?", clientHistoryKey).Limit(1).Find(&setting).Error
	return err == nil && setting.Value == "true"
}

// keepNewest drops a client's rows of one history table past the cap.
func keepNewest(tx *gorm.DB, table any, email string, kept int) error {
	newest := tx.Model(table).Select("id").Where("email = ?", email).Order("id DESC").Limit(kept)
	return tx.Where("email = ? AND id NOT IN (?)", email, newest).Delete(table).Error
}

// recordUsage keeps what the matching clients have used, before it is set to zero.
// History is not worth failing the reset for: an error is only logged.
func recordUsage(tx *gorm.DB, reason string, where string, args ...any) {
	if !clientHistoryOn(tx) {
		return
	}
	var used []xray.ClientTraffic
	err := tx.Model(xray.ClientTraffic{}).Where(where, args...).Where("up > 0 OR down > 0").Find(&used).Error
	now := time.Now().UnixMilli()
	for _, client := range used {
		if err != nil {
			break
		}
		err = tx.Create(&model.ClientUsagePeriod{Email: client.Email, At: now, Up: client.Up, Down: client.Down, Reason: reason}).Error
		if err == nil {
			err = keepNewest(tx, &model.ClientUsagePeriod{}, client.Email, usagePeriodsKept)
		}
	}
	if err != nil {
		logger.Warning("unable to record client usage history:", err)
	}
}

// clientChanges lists the fields that differ, under the client's new email.
func clientChanges(before, after model.Client) []model.ClientChange {
	var changes []model.ClientChange
	now := time.Now().UnixMilli()
	add := func(field string, old, new any) {
		if old != new {
			changes = append(changes, model.ClientChange{
				Email: after.Email, At: now, Field: field, OldValue: fmt.Sprint(old), NewValue: fmt.Sprint(new),
			})
		}
	}
	add("email", before.Email, after.Email)
	add("enable", before.Enable, after.Enable)
	add("totalGB", before.TotalGB, after.TotalGB)
	add("expiryTime", before.ExpiryTime, after.ExpiryTime)
	add("reset", before.Reset, after.Reset)
	add("limitIp", before.LimitIP, after.LimitIP)
	add("sessionLimit", before.SessionLimit, after.SessionLimit)
	add("flow", before.Flow, after.Flow)
	add("security", before.Security, after.Security)
	add("subId", before.SubID, after.SubID)
	add("tgId", before.TgID, after.TgID)
	add("comment", before.Comment, after.Comment)
	if before.ID != after.ID || before.Password != after.Password || before.Auth != after.Auth {
		changes = append(changes, model.ClientChange{Email: after.Email, At: now, Field: "credentials"})
	}
	return changes
}

// clientOfMap reads a stored client; a field of an unexpected type is left empty.
func clientOfMap(stored map[string]any) model.Client {
	var client model.Client
	if data, err := json.Marshal(stored); err == nil {
		_ = json.Unmarshal(data, &client)
	}
	return client
}

func recordChanges(tx *gorm.DB, changes []model.ClientChange) {
	if len(changes) == 0 || !clientHistoryOn(tx) {
		return
	}
	err := tx.CreateInBatches(&changes, 500).Error
	for _, change := range changes {
		if err != nil {
			break
		}
		err = keepNewest(tx, &model.ClientChange{}, change.Email, clientChangeKept)
	}
	if err != nil {
		logger.Warning("unable to record client changes:", err)
	}
}

// ClientHistory is what the panel shows about a client's past.
type ClientHistory struct {
	Enabled bool                      `json:"enabled"` // recording is on, for all clients
	Periods []model.ClientUsagePeriod `json:"periods"`
	Changes []model.ClientChange      `json:"changes"`
}

// History returns the recorded past of a client, newest first.
func (s *ClientExtrasService) History(email string) (*ClientHistory, error) {
	db := database.GetDB()
	history := &ClientHistory{
		Enabled: clientHistoryOn(db),
		Periods: []model.ClientUsagePeriod{},
		Changes: []model.ClientChange{},
	}
	if err := db.Where("email = ?", email).Order("id DESC").Find(&history.Periods).Error; err != nil {
		return nil, err
	}
	err := db.Where("email = ?", email).Order("id DESC").Find(&history.Changes).Error
	return history, err
}

// SetHistoryEnabled turns recording on or off. What was recorded stays.
func (s *ClientExtrasService) SetHistoryEnabled(on bool) error {
	return (&SettingService{}).setBool(clientHistoryKey, on)
}

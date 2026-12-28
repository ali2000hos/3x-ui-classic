package database

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"gorm.io/gorm"
)

// ClearUnenforcedLimits runs only on explicit request after migration. A stopped
// or broken jail is not a missing package and must never erase saved policy.
func ClearUnenforcedLimits() error {
	if _, err := exec.LookPath("fail2ban-client"); !errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	return GetDB().Transaction(func(tx *gorm.DB) error {
		var rows []model.Inbound
		if err := tx.Select("id", "settings").Where("settings LIKE ?", "%limitIp%").Find(&rows).Error; err != nil {
			return err
		}
		for _, row := range rows {
			data, changed, err := resetIPLimits(row.Settings)
			if err != nil {
				return fmt.Errorf("inbound %d: %w", row.Id, err)
			}
			if changed {
				if err := tx.Model(&model.Inbound{}).Where("id = ?", row.Id).UpdateColumn("settings", data).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func resetIPLimits(settings string) (string, bool, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(settings), &object); err != nil {
		return settings, false, err
	}
	raw, ok := object["clients"]
	if !ok {
		return settings, false, nil
	}
	var clients []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &clients); err != nil {
		return settings, false, err
	}
	changed := false
	for _, c := range clients {
		var n int
		if json.Unmarshal(c["limitIp"], &n) == nil && n > 0 {
			c["limitIp"] = json.RawMessage("0")
			changed = true
		}
	}
	if !changed {
		return settings, false, nil
	}
	b, err := json.Marshal(clients)
	if err != nil {
		return settings, false, err
	}
	object["clients"] = b
	b, err = json.Marshal(object)
	return string(b), true, err
}

package service

import (
	"os"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"gorm.io/gorm"
)

var sessionUpgradeMu sync.Mutex

// Commit the migration marker with the key. A restart must never rotate a
// second time just because a previous migration stopped between two writes.
func sessionSecret(manual bool) ([]byte, error) {
	sessionUpgradeMu.Lock()
	defer sessionUpgradeMu.Unlock()
	var secret []byte
	err := database.GetDB().Transaction(func(tx *gorm.DB) error {
		var key, marker model.Setting
		err := tx.Where("key = ?", "secret").First(&key).Error
		if err != nil && !database.IsNotFound(err) {
			return err
		}
		err = tx.Where("key = ?", "classicSecretV1").First(&marker).Error
		if err != nil && !database.IsNotFound(err) {
			return err
		}
		if manual || key.Value == "" || (marker.Value != "1" && strings.EqualFold(os.Getenv("XUI_ROTATE_LEGACY_SECRET"), "true")) {
			key.Key, key.Value = "secret", random.Seq(32)
			if err := tx.Save(&key).Error; err != nil {
				return err
			}
			marker.Key, marker.Value = "classicSecretV1", "1"
			if err := tx.Save(&marker).Error; err != nil {
				return err
			}
		}
		secret = []byte(key.Value)
		return nil
	})
	return secret, err
}

// Keep the previous path across restarts so browsers which were closed at
// upgrade time also expire the old cookie on their next visit.
func (s *SettingService) PreviousCookiePath(base string) (string, error) {
	var current, previous model.Setting
	err := database.GetDB().Transaction(func(tx *gorm.DB) error {
		for _, row := range []*model.Setting{&current, &previous} {
			key := "classicCookiePath"
			if row == &previous {
				key = "classicPreviousCookiePath"
			}
			e := tx.Where("key = ?", key).First(row).Error
			if e != nil && !database.IsNotFound(e) {
				return e
			}
			row.Key = key
		}
		if current.Value == base {
			return nil
		}
		previous.Value = current.Value
		if previous.Value == "" && base != "/" {
			previous.Value = "/"
		}
		current.Value = base
		if err := tx.Save(&previous).Error; err != nil {
			return err
		}
		return tx.Save(&current).Error
	})
	return previous.Value, err
}

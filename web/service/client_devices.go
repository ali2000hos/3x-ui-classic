package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
)

const (
	maxDeviceLimit = 100
	minDeviceID    = 6
)

// DeviceRequest is what a subscription request says about its device.
type DeviceRequest struct {
	ID        string // the X-HWID header
	UserAgent string
	Device    string
}

// DeviceVerdict says whether a subscription request may have the configs.
type DeviceVerdict int

const (
	DeviceUnlimited DeviceVerdict = iota // nothing restricts this subscription
	DeviceAllowed
	DeviceNoID // the app sends no device id
	DeviceOverLimit
	DeviceBlocked
)

// the emails of the clients that share a subscription id, whatever their inbound's state
const emailsOfSubID = `SELECT json_extract(client.value, '$.email') FROM inbounds,
	json_each(json_extract(inbounds.settings, '$.clients')) AS client
	WHERE json_extract(client.value, '$.subId') = ?`

// Apply the strictest shared cap to the existing subscription limit. Zero is unlimited.
func deviceLimit(tx *gorm.DB, subID string) (int, error) {
	var limit int
	var shared int
	if err := tx.Raw(`SELECT COALESCE(MIN(p.device_limit),0) FROM account_policies p JOIN account_members m ON m.account_id=p.id
 JOIN client_traffics t ON t.id=m.traffic_id JOIN inbounds i ON i.id=t.inbound_id AND i.user_id=p.owner
 WHERE p.device_limit>0 AND t.email IN (`+emailsOfSubID+`)`, subID).Scan(&shared).Error; err != nil {
		return 0, err
	}
	var limits int64
	// most panels set no limit: do not read the clients of every inbound for them
	if err := tx.Model(&model.ClientDeviceLimit{}).Count(&limits).Error; err != nil || limits == 0 {
		return shared, err
	}
	err := tx.Model(&model.ClientDeviceLimit{}).Where("email IN ("+emailsOfSubID+")", subID).
		Select("COALESCE(MAX(devices), 0)").Scan(&limit).Error
	if shared > 0 && (limit == 0 || limit > shared) {
		limit = shared
	}
	return limit, err
}

// DevicesRestricted reports a subscription whose configs only some devices may have.
func (s *ClientExtrasService) DevicesRestricted(subID string) (bool, error) {
	db := database.GetDB()
	var blocked int64
	if err := db.Model(&model.ClientDevice{}).Where("sub_id = ? AND blocked", subID).Count(&blocked).Error; err != nil {
		return false, err
	}
	if blocked > 0 {
		return true, nil
	}
	limit, err := deviceLimit(db, subID)
	return limit > 0, err
}

// CheckDevice applies the device limit to one subscription request, registering a new
// device while there is room for it.
func (s *ClientExtrasService) CheckDevice(subID string, request DeviceRequest) (DeviceVerdict, error) {
	restricted, err := s.DevicesRestricted(subID)
	if err != nil || !restricted {
		return DeviceUnlimited, err
	}
	id := strings.TrimSpace(request.ID)
	sum := sha256.Sum256([]byte(id))
	hash := hex.EncodeToString(sum[:])
	verdict := DeviceAllowed
	// the transaction holds the write lock from its start, so two new devices cannot
	// both take the last place
	err = database.GetDB().Transaction(func(tx *gorm.DB) error {
		limit, err := deviceLimit(tx, subID)
		if err != nil {
			return err
		}
		var device model.ClientDevice
		if len(id) >= minDeviceID {
			err = tx.Where("sub_id = ? AND hwid_hash = ?", subID, hash).Limit(1).Find(&device).Error
			if err != nil {
				return err
			}
		}
		switch {
		case device.Blocked:
			verdict = DeviceBlocked
			return nil
		case limit == 0:
			verdict = DeviceUnlimited
			return nil
		case len(id) < minDeviceID:
			verdict = DeviceNoID
			return nil
		case device.Id != 0:
			// A central cap can decrease without removing device history.
			var ahead int64
			if err := tx.Model(&model.ClientDevice{}).Where("sub_id=? AND NOT blocked AND (last_seen>? OR (last_seen=? AND id>?))", subID, device.LastSeen, device.LastSeen, device.Id).Count(&ahead).Error; err != nil {
				return err
			}
			if ahead >= int64(limit) {
				verdict = DeviceOverLimit
				return nil
			}
		case device.Id == 0:
			var used int64
			if err := tx.Model(&model.ClientDevice{}).Where("sub_id = ? AND NOT blocked", subID).Count(&used).Error; err != nil {
				return err
			}
			if used >= int64(limit) {
				verdict = DeviceOverLimit
				return nil
			}
			device = model.ClientDevice{SubID: subID, HwidHash: hash, FirstSeen: time.Now().UnixMilli()}
		}
		device.LastSeen = time.Now().UnixMilli()
		device.UserAgent = clipText(request.UserAgent)
		device.Device = clipText(request.Device)
		return tx.Save(&device).Error
	})
	return verdict, err
}

// clipText bounds what a stranger's request may store.
func clipText(text string) string {
	if runes := []rune(text); len(runes) > 256 {
		return string(runes[:256])
	}
	return text
}

// subIDOfClient finds a client's subscription id.
func subIDOfClient(tx *gorm.DB, email string) (string, error) {
	var subID string
	err := tx.Raw(`SELECT COALESCE(json_extract(client.value, '$.subId'), '') FROM inbounds,
		json_each(json_extract(inbounds.settings, '$.clients')) AS client
		WHERE json_extract(client.value, '$.email') = ? LIMIT 1`, email).Scan(&subID).Error
	return subID, err
}

// SetDeviceLimit sets how many devices may fetch a client's subscription; 0 removes the
// limit. A lower limit forgets the devices that were seen longest ago.
func (s *ClientExtrasService) SetDeviceLimit(email string, limit int) error {
	if err := requireClient(email); err != nil {
		return err
	}
	if limit < 0 || limit > maxDeviceLimit {
		return common.NewError("the device limit must be between 0 and", maxDeviceLimit)
	}
	return database.GetDB().Transaction(func(tx *gorm.DB) error {
		subID, err := subIDOfClient(tx, email)
		if err != nil {
			return err
		}
		if limit == 0 {
			return tx.Where("email = ?", email).Delete(&model.ClientDeviceLimit{}).Error
		}
		if subID == "" {
			return errors.New("the client has no subscription id")
		}
		if err := tx.Save(&model.ClientDeviceLimit{Email: email, Devices: limit}).Error; err != nil {
			return err
		}
		effective, err := deviceLimit(tx, subID)
		if err != nil {
			return err
		}
		keep := tx.Model(&model.ClientDevice{}).Select("id").Where("sub_id = ? AND NOT blocked", subID).
			Order("last_seen DESC, id DESC").Limit(effective)
		return tx.Where("sub_id = ? AND NOT blocked AND id NOT IN (?)", subID, keep).Delete(&model.ClientDevice{}).Error
	})
}

// ClientDevices is what the panel shows about the devices of a client.
type ClientDevices struct {
	Limit   int                  `json:"limit"` // the client's own
	Devices []model.ClientDevice `json:"devices"`
}

// Devices returns the limit of a client and the devices of its subscription.
func (s *ClientExtrasService) Devices(email string) (*ClientDevices, error) {
	db := database.GetDB()
	result := &ClientDevices{Devices: []model.ClientDevice{}}
	var limit model.ClientDeviceLimit
	if err := db.Where("email = ?", email).Limit(1).Find(&limit).Error; err != nil {
		return nil, err
	}
	result.Limit = limit.Devices
	subID, err := subIDOfClient(db, email)
	if err != nil || subID == "" {
		return result, err
	}
	err = db.Where("sub_id = ?", subID).Order("last_seen DESC").Find(&result.Devices).Error
	return result, err
}

// ManageDevice blocks, unblocks or forgets one device of a client's subscription, or
// with "clear" forgets all that are not blocked. A block stays until it is lifted.
func (s *ClientExtrasService) ManageDevice(email string, id int, action string) error {
	if err := requireClient(email); err != nil {
		return err
	}
	return database.GetDB().Transaction(func(tx *gorm.DB) error {
		subID, err := subIDOfClient(tx, email)
		if err != nil || subID == "" {
			return err
		}
		if action == "clear" {
			return tx.Where("sub_id = ? AND NOT blocked", subID).Delete(&model.ClientDevice{}).Error
		}
		var device model.ClientDevice
		if err := tx.Where("sub_id = ? AND id = ?", subID, id).First(&device).Error; err != nil {
			return err
		}
		switch action {
		case "block":
			return tx.Model(&device).Update("blocked", true).Error
		case "unblock":
			limit, err := deviceLimit(tx, subID)
			if err != nil {
				return err
			}
			var used int64
			if err := tx.Model(&model.ClientDevice{}).Where("sub_id = ? AND NOT blocked", subID).Count(&used).Error; err != nil {
				return err
			}
			// a blocked device holds no place, so it needs a free one to come back
			if device.Blocked && limit > 0 && used >= int64(limit) {
				return common.NewError("the device limit is reached: remove a device first")
			}
			return tx.Model(&device).Update("blocked", false).Error
		case "delete":
			if device.Blocked {
				return common.NewError("unblock the device before removing it")
			}
			return tx.Delete(&device).Error
		}
		return common.NewError("unknown action:", action)
	})
}

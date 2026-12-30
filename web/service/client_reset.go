package service

import (
	"slices"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm"
)

// MonthlyResetDue: monthly resets are checked daily; a month shorter than the chosen day
// resets on its last one.
func MonthlyResetDue(day int, now time.Time) bool {
	last := time.Date(now.Year(), now.Month()+1, 0, 0, 0, 0, 0, now.Location()).Day()
	return now.Day() == min(max(day, 1), last)
}

// ResetClientsOnOwnCycle zeroes the usage of the clients whose own reset period this is and
// brings back those their quota had switched off. A client switched off otherwise stays so.
func (s *InboundService) ResetClientsOnOwnCycle(period string, now time.Time) (int, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return 0, err
	}
	count := 0
	restart := false
	err := database.GetDB().Transaction(func(tx *gorm.DB) error {
		var rows []xray.ClientTraffic
		err := tx.Where("traffic_reset = ? and (enable = ? or (total > 0 and up + down >= total))", period, true).Find(&rows).Error
		if err != nil {
			return err
		}
		if period == "monthly" {
			rows = slices.DeleteFunc(rows, func(row xray.ClientTraffic) bool { return !MonthlyResetDue(row.TrafficResetDay, now) })
		}
		emails := make([]string, 0, len(rows))
		for _, row := range rows {
			emails = append(emails, row.Email)
		}
		for _, batch := range chunkStrings(emails, sqliteMaxVars) {
			// before the counters go to zero: they tell a used-up client from the others
			recordUsage(tx, "cycle", "email IN ?", batch)
			changed, err := s.reenableUsedUp(tx, "email IN ?", batch)
			if err != nil {
				return err
			}
			restart = restart || changed
			err = tx.Model(xray.ClientTraffic{}).
				Where("email IN ? and total > 0 and up + down >= total and (expiry_time <= 0 or expiry_time > ?)", batch, now.UnixMilli()).
				Update("enable", true).Error
			if err != nil {
				return err
			}
			if err = tx.Model(xray.ClientTraffic{}).Where("email IN ?", batch).Updates(map[string]any{"up": 0, "down": 0}).Error; err != nil {
				return err
			}
		}
		count = len(emails)
		return nil
	})
	if err == nil && restart {
		isNeedXrayRestart.Store(true) // applied by the 30s job
	}
	return count, err
}

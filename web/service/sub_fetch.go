package service

import (
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
)

// RecordSubFetch notes when the clients of a subscription last had it fetched, if the admin
// asked for that. Once a minute is enough for apps that refresh in bursts.
func (s *InboundService) RecordSubFetch(subId string, now time.Time) error {
	on, err := (&SettingService{}).GetSubTrackLastFetch()
	if err != nil || !on {
		return err
	}
	inboundWrites.Lock() // a traffic sample saves whole rows and would write the old time back
	defer inboundWrites.Unlock()
	return database.GetDB().Exec(`UPDATE client_traffics SET last_sub_fetch = ?
		WHERE coalesce(last_sub_fetch, 0) <= ? AND email IN (
			SELECT JSON_EXTRACT(client.value, '$.email')
			FROM inbounds, JSON_EACH(JSON_EXTRACT(inbounds.settings, '$.clients')) AS client
			WHERE JSON_EXTRACT(client.value, '$.subId') = ?)`,
		now.UnixMilli(), now.Add(-time.Minute).UnixMilli(), subId).Error
}

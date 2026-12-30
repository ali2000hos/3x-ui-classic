package service

import (
	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/tuic"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"gorm.io/gorm"
	"sync"
	"time"
)

func recordProtocolHour(tx *gorm.DB, t *xray.Traffic, hour int64) {
	if t.Up < 0 || t.Down < 0 || t.Up+t.Down <= 0 {
		return
	}
	// Same transaction as the inbound total, independent of user-level counters.
	err := tx.Exec(`INSERT INTO protocol_hours(hour,user_id,protocol,bytes)
 SELECT ?,user_id,protocol,? FROM inbounds WHERE tag=?
 ON CONFLICT(hour,user_id,protocol) DO UPDATE SET bytes=protocol_hours.bytes+excluded.bytes`, hour, t.Up+t.Down, t.Tag).Error
	if err != nil {
		logger.Warning("Hourly traffic sample unavailable")
		return
	}
	if tx.Exec(`INSERT INTO inbound_days(day,user_id,inbound_id,bytes)
 SELECT ?,user_id,id,? FROM inbounds WHERE tag=?
 ON CONFLICT(day,user_id,inbound_id) DO UPDATE SET bytes=inbound_days.bytes+excluded.bytes`, hour/24, t.Up+t.Down, t.Tag).Error != nil {
		logger.Warning("Daily inbound sample unavailable")
	}
}

type activityRow struct {
	Flow *singFlowInfo `json:",omitempty"`
	tuic.Session
	Inbound  int
	Protocol model.Protocol
	Count    int
}
type protocolPeriod struct {
	Protocol                  model.Protocol
	Daily, Monthly, FirstHour int64
}
type inboundPeriod struct {
	InboundID                int
	Daily, Monthly, FirstDay int64
}
type activityReport struct {
	InboundPeriods []inboundPeriod     `json:",omitempty"`
	Gost           []coremgr.GostStats `json:",omitempty"`
	Now            int64
	Unavailable    []int
	History        bool
	Rows           []activityRow
	Hours          []model.ProtocolHour
	Periods        []protocolPeriod `json:",omitempty"`
}

var telegramHistory struct {
	sync.Mutex
	rows map[int][]activityRow
	hour int64
}

func SampleActivity() {
	db := database.GetDB()
	enabled := clientHistoryOn(db)
	tuic.HistoryEnabled.Store(enabled)
	now := time.Now()
	telegramHistory.Lock()
	defer telegramHistory.Unlock()
	hour := now.Unix() / 3600
	if telegramHistory.hour != hour {
		if db.Where("hour < ?", hour-31*24+1).Delete(&model.ProtocolHour{}).Error == nil {
			if db.Where("day < ?", hour/24-30).Delete(&model.InboundDay{}).Error == nil {
				telegramHistory.hour = hour
			}
		}
	}
	if !enabled {
		telegramHistory.rows = nil
		return
	}
	var ids []int
	if db.Model(&model.Inbound{}).Where("protocol = ?", model.MTProto).Pluck("id", &ids).Error != nil {
		return
	}
	next := map[int][]activityRow{}
	for _, id := range ids {
		rows := telegramHistory.rows[id]
		last := map[string]int{}
		for _, v := range rows {
			last[v.Email] = v.Count
		}
		for email, n := range mtproto.Default.Counts(id) {
			if last[email] != n {
				rows = append(rows, activityRow{Session: tuic.Session{Email: email, Ended: now.UnixMilli()}, Inbound: id, Protocol: model.MTProto, Count: n})
			}
		}
		if len(rows) > 512 {
			rows = rows[len(rows)-512:]
		}
		next[id] = rows
	}
	telegramHistory.rows = next
}
func Activity(user int, history bool) (activityReport, error) {
	db := database.GetDB()
	r := activityReport{Now: time.Now().UnixMilli(), History: clientHistoryOn(db), Rows: []activityRow{}}
	var ins []model.Inbound
	if err := db.Select("id,protocol,enable").Where("user_id = ? AND protocol IN ?", user, []model.Protocol{model.TUIC, model.MTProto, model.TrustTunnel}).Find(&ins).Error; err != nil {
		return r, err
	}
	for _, in := range ins {
		if in.Protocol == model.TUIC {
			rows, up := tuic.GetManager().Sessions(in.Id, history && r.History)
			if in.Enable && !up {
				r.Unavailable = append(r.Unavailable, in.Id)
			}
			for _, row := range rows {
				r.Rows = append(r.Rows, activityRow{Session: row, Inbound: in.Id, Protocol: in.Protocol, Count: 1})
			}
		} else {
			counts := mtproto.Default.Counts(in.Id)
			if in.Protocol == model.TrustTunnel {
				counts = trustCounts(in.Id)
			}
			if in.Enable && counts == nil {
				r.Unavailable = append(r.Unavailable, in.Id)
			}
			for email, n := range counts {
				if n > 0 {
					r.Rows = append(r.Rows, activityRow{Session: tuic.Session{Email: email}, Inbound: in.Id, Protocol: in.Protocol, Count: n})
				}
			}
			if history && r.History {
				telegramHistory.Lock()
				r.Rows = append(r.Rows, telegramHistory.rows[in.Id]...)
				telegramHistory.Unlock()
			}
		}
	}
	if history {
		hour := r.Now / 3600000
		err := db.Where("user_id=? AND hour BETWEEN ? AND ?", user, hour-23, hour).Find(&r.Hours).Error
		if err != nil {
			return r, err
		}
		r.Periods, err = trafficPeriods(db, user, hour)
		if err == nil {
			r.InboundPeriods, err = inboundPeriods(db, user, hour)
		}
		return r, err
	}
	return r, nil
}

// Reuse recorded inbound deltas. Account and client counters cover the same bytes.
func monthStartHour(hour int64) int64 {
	now := time.Unix(hour*3600, 0).UTC()
	return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Unix() / 3600
}
func inboundPeriods(db *gorm.DB, user int, hour int64) ([]inboundPeriod, error) {
	var rows []inboundPeriod
	err := db.Model(&model.InboundDay{}).Select("inbound_id, MIN(day) AS first_day, SUM(bytes) AS monthly, SUM(CASE WHEN day = ? THEN bytes ELSE 0 END) AS daily", hour/24).Where("user_id=? AND day BETWEEN ? AND ?", user, monthStartHour(hour)/24, hour/24).Group("inbound_id").Scan(&rows).Error
	return rows, err
}
func trafficPeriods(db *gorm.DB, user int, hour int64) ([]protocolPeriod, error) {
	start := monthStartHour(hour)
	var rows []protocolPeriod
	err := db.Model(&model.ProtocolHour{}).Select("protocol, MIN(hour) AS first_hour, SUM(bytes) AS monthly, SUM(CASE WHEN hour >= ? THEN bytes ELSE 0 END) AS daily", hour-hour%24).Where("user_id=? AND hour BETWEEN ? AND ?", user, start, hour).Group("protocol").Order("protocol").Scan(&rows).Error
	return rows, err
}

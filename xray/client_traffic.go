package xray

// ClientTraffic represents traffic statistics and limits for a specific client.
// It tracks upload/download usage, expiry times, and online status for inbound clients.
type ClientTraffic struct {
	Id         int    `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	InboundId  int    `json:"inboundId" form:"inboundId"`
	Enable     bool   `json:"enable" form:"enable"`
	Email      string `json:"email" form:"email" gorm:"unique"`
	UUID       string `json:"uuid" form:"uuid" gorm:"-"`
	SubId      string `json:"subId" form:"subId" gorm:"-"`
	Up         int64  `json:"up" form:"up"`
	Down       int64  `json:"down" form:"down"`
	AllTime    int64  `json:"allTime" form:"allTime"`
	ExpiryTime int64  `json:"expiryTime" form:"expiryTime" gorm:"index:idx_client_traffics_renew,priority:1"`
	Total      int64  `json:"total" form:"total"`
	Reset      int    `json:"reset" form:"reset" gorm:"default:0;index:idx_client_traffics_renew,priority:2"`
	LastOnline int64  `json:"lastOnline" form:"lastOnline" gorm:"default:0"`
	// added after 2.9: the default fills the rows an upgrade finds
	ResetMax   int `json:"resetMax" form:"resetMax" gorm:"default:0"`     // auto renewals allowed, 0 is unlimited
	ResetCount int `json:"resetCount" form:"resetCount" gorm:"default:0"` // auto renewals done
	// calendar renewal, as in the client settings
	ResetDay     int   `json:"resetDay" form:"resetDay" gorm:"default:0"`
	ResetWeekday int   `json:"resetWeekday" form:"resetWeekday" gorm:"default:0"`
	LastSubFetch int64 `json:"lastSubFetch" form:"lastSubFetch" gorm:"default:0"` // unix ms, only with subTrackLastFetch
	// the client's own usage reset cycle
	TrafficReset    string `json:"trafficReset" form:"trafficReset" gorm:"default:''"`
	TrafficResetDay int    `json:"trafficResetDay" form:"trafficResetDay" gorm:"default:0"`
}

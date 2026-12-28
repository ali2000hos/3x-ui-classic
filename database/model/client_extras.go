package model

// Kinds of ClientExternalLink.
const (
	ExternalLinkKindLink         = "link"         // one share link, served as it is
	ExternalLinkKindSubscription = "subscription" // a subscription URL whose links are fetched
)

// ClientExternalLink is a link from elsewhere that is added to a client's subscription.
// Clients have no table of their own, so it is keyed by their email like client_traffics.
type ClientExternalLink struct {
	Id        int    `json:"-" gorm:"primaryKey;autoIncrement"`
	Email     string `json:"-" gorm:"index;not null"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Remark    string `json:"remark"`
	UserAgent string `json:"userAgent"` // sent when fetching a subscription
}

// ClientDeviceLimit is how many devices may fetch a client's subscription. No row, no limit.
type ClientDeviceLimit struct {
	Email   string `gorm:"primaryKey"`
	Devices int
}

// ClientDevice is a device that fetched a limited subscription. Only a hash of the id it
// sends (X-HWID) is kept. A blocked one holds no place under the limit.
type ClientDevice struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	SubID     string `json:"-" gorm:"uniqueIndex:idx_client_device;not null"`
	HwidHash  string `json:"-" gorm:"uniqueIndex:idx_client_device;not null"`
	Blocked   bool   `json:"blocked"`
	FirstSeen int64  `json:"firstSeen"`
	LastSeen  int64  `json:"lastSeen"`
	UserAgent string `json:"userAgent"`
	Device    string `json:"device"` // system, version and model as the app names them
}

// ClientUsagePeriod is what a client had used when its counters were set back to zero.
type ClientUsagePeriod struct {
	Id     int    `json:"-" gorm:"primaryKey;autoIncrement"`
	Email  string `json:"-" gorm:"index;not null"`
	At     int64  `json:"at"`
	Up     int64  `json:"up"`
	Down   int64  `json:"down"`
	Reason string `json:"reason"` // "reset" or "renew"
}

// ClientChange is one changed field of a client. Credentials are never written.
type ClientChange struct {
	Id       int    `json:"-" gorm:"primaryKey;autoIncrement"`
	Email    string `json:"-" gorm:"index;not null"`
	At       int64  `json:"at"`
	Field    string `json:"field"`
	OldValue string `json:"oldValue"`
	NewValue string `json:"newValue"`
}

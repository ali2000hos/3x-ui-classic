package model

// AccountPolicy contains no client passwords. The API token is returned once.
type AccountPolicy struct {
	ID                              int `gorm:"primaryKey"`
	Owner                           int `gorm:"index" json:"-"`
	Name                            string
	Enabled                         bool
	Protocols                       string
	Quota, Expiry, Used, PauseUntil int64
	SessionLimit, DeviceLimit       int
	TokenHash                       string `gorm:"index" json:"-"`
}
type AccountMember struct {
	TrafficID      int `gorm:"primaryKey;autoIncrement:false"`
	AccountID      int `gorm:"index"`
	InboundID      int
	Previous, Used int64
	Held           bool
}
type AccountEvent struct {
	ID        int `gorm:"primaryKey"`
	AccountID int `gorm:"index" json:"-"`
	At, Used  int64
	Event     string
}

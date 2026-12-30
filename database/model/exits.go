package model

// ExitState is what the panel knows about an exit that is fed by a subscription. The
// admin's part, name and address, lives in the Xray template under "exits".
type ExitState struct {
	ID      string `gorm:"primaryKey"` // the id of the exit, for a subscription with "/" and a hash of the address
	Source  string `json:"-"`          // the address the members came from
	Members string `json:"-"`          // JSON list of ExitMember, the last good answer
	Skipped int    // links of the last answer that cannot be used here
	Fetched int64  // of the last good answer, unix seconds
	Tried   int64  // last attempt
	Error   string // of the last attempt, empty after a good one
	Choice  string // key of the member in use
	Pinned  bool   // the admin chose it, the panel must not change it
}

// ExitMember is one configuration of a subscription.
type ExitMember struct {
	Key      string         `json:"key"` // 8 hex digits, stays the same when only the credential changes
	Name     string         `json:"name"`
	Outbound map[string]any `json:"outbound"` // without a tag
}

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

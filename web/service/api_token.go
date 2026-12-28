package service

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/random"
)

// The panel API takes tokens besides the login session: one unnamed one and any number of
// named ones. There is none until the command line creates it; only hashes are stored.
const (
	APITokenRead = "read" // inbounds, clients, traffic and server status
	APITokenFull = "full" // everything the panel API does
)

type apiToken struct {
	Hash    string `json:"hash"`
	Scope   string `json:"scope"`
	Expires int64  `json:"expires"` // unix seconds, 0 never
}

func tokenHash(token string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(token))) }

func checkAPIToken(scope string, days int) error {
	if scope != APITokenRead && scope != APITokenFull {
		return fmt.Errorf("the scope must be %s or %s", APITokenRead, APITokenFull)
	}
	if days < 0 || days > 3650 {
		return fmt.Errorf("days must be 0 to 3650")
	}
	return nil
}

// NewAPIToken replaces the token and returns the new one, which cannot be read again.
func (s *SettingService) NewAPIToken(scope string, days int) (string, error) {
	if err := checkAPIToken(scope, days); err != nil {
		return "", err
	}
	token := random.Seq(48)
	stored := apiToken{Hash: tokenHash(token), Scope: scope}
	if days > 0 {
		stored.Expires = time.Now().AddDate(0, 0, days).Unix()
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return "", err
	}
	return token, s.saveSetting("apiToken", string(data))
}

func (s *SettingService) RevokeAPIToken() error {
	return s.saveSetting("apiToken", "")
}

// matches reports whether token is this one and has not expired.
func (t apiToken) matches(token string) bool {
	return subtle.ConstantTimeCompare([]byte(t.Hash), []byte(tokenHash(token))) == 1 &&
		(t.Expires == 0 || time.Now().Unix() < t.Expires)
}

// APITokenScope is the scope of a valid, unexpired and enabled token, or empty.
func (s *SettingService) APITokenScope(token string) string {
	value, err := s.getString("apiToken")
	stored := apiToken{}
	if err == nil && value != "" && json.Unmarshal([]byte(value), &stored) == nil && stored.matches(token) {
		return stored.Scope
	}
	named, err := s.NamedAPITokens()
	if err != nil {
		return ""
	}
	for _, t := range named {
		if !t.Disabled && t.matches(token) {
			return t.Scope
		}
	}
	return ""
}

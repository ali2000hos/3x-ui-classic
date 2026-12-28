package service

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/random"
)

// NamedAPIToken is one of the tokens that are told apart by name, so that each program has
// its own and can be switched off alone.
type NamedAPIToken struct {
	Name     string `json:"name"`
	Disabled bool   `json:"disabled,omitempty"`
	Days     int    `json:"days"` // lifetime it was made with
	apiToken
}

// NamedAPITokens lists them; the secrets themselves are not kept.
func (s *SettingService) NamedAPITokens() ([]NamedAPIToken, error) {
	value, err := s.getString("apiTokens")
	if err != nil || value == "" {
		return nil, err
	}
	var tokens []NamedAPIToken
	return tokens, json.Unmarshal([]byte(value), &tokens)
}

func (s *SettingService) saveNamedAPITokens(tokens []NamedAPIToken) error {
	data, err := json.Marshal(tokens)
	if err != nil {
		return err
	}
	return s.saveSetting("apiTokens", string(data))
}

// renew gives the token a new secret that lives as long as it was made for.
func (t *NamedAPIToken) renew() string {
	token := random.Seq(48)
	t.Hash, t.Expires = tokenHash(token), 0
	if t.Days > 0 {
		t.Expires = time.Now().AddDate(0, 0, t.Days).Unix()
	}
	return token
}

// NewNamedAPIToken adds a token and returns its secret, which cannot be read again.
func (s *SettingService) NewNamedAPIToken(name, scope string, days int) (string, error) {
	if err := checkAPIToken(scope, days); err != nil {
		return "", err
	}
	if name = strings.TrimSpace(name); name == "" || len(name) > 64 {
		return "", fmt.Errorf("the name must be 1 to 64 characters")
	}
	tokens, err := s.NamedAPITokens()
	if err != nil {
		return "", err
	}
	if slices.ContainsFunc(tokens, func(t NamedAPIToken) bool { return t.Name == name }) {
		return "", fmt.Errorf("there is a token named %q already", name)
	}
	added := NamedAPIToken{Name: name, Days: days, apiToken: apiToken{Scope: scope}}
	token := added.renew()
	return token, s.saveNamedAPITokens(append(tokens, added))
}

// changeNamedAPIToken saves what change did to the token of that name.
func (s *SettingService) changeNamedAPIToken(name string, change func(*NamedAPIToken)) error {
	tokens, err := s.NamedAPITokens()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(tokens, func(t NamedAPIToken) bool { return t.Name == strings.TrimSpace(name) })
	if i < 0 {
		return fmt.Errorf("there is no token named %q", name)
	}
	change(&tokens[i])
	return s.saveNamedAPITokens(tokens)
}

func (s *SettingService) SetAPITokenEnabled(name string, enabled bool) error {
	return s.changeNamedAPIToken(name, func(t *NamedAPIToken) { t.Disabled = !enabled })
}

func (s *SettingService) RevokeNamedAPIToken(name string) error {
	tokens, err := s.NamedAPITokens()
	if err != nil {
		return err
	}
	left := slices.DeleteFunc(slices.Clone(tokens), func(t NamedAPIToken) bool { return t.Name == strings.TrimSpace(name) })
	if len(left) == len(tokens) {
		return fmt.Errorf("there is no token named %q", name)
	}
	return s.saveNamedAPITokens(left)
}

// RotateNamedAPIToken gives the token a new secret, keeping its name, scope and lifetime;
// the old secret stops working at once.
func (s *SettingService) RotateNamedAPIToken(name string) (string, error) {
	token := ""
	err := s.changeNamedAPIToken(name, func(t *NamedAPIToken) { token = t.renew() })
	if err != nil {
		return "", err
	}
	return token, nil
}

// SetAPITokenScope narrows or widens what a token reaches without changing its secret.
func (s *SettingService) SetAPITokenScope(name, scope string) error {
	if err := checkAPIToken(scope, 0); err != nil {
		return err
	}
	return s.changeNamedAPIToken(name, func(t *NamedAPIToken) { t.Scope = scope })
}

package service

import (
	"errors"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/totp"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

var (
	ErrTwoFactorCode   = errors.New("wrong or missing two-factor code")
	ErrTwoFactorSecret = errors.New("the two-factor key is empty or not base32")
)

// VerifyTwoFactor passes when two-factor is off, or the code is right for the stored key.
func (s *SettingService) VerifyTwoFactor(code string) error {
	enabled, err := s.GetTwoFactorEnable()
	if err != nil || !enabled {
		return err
	}
	token, err := s.GetTwoFactorToken()
	if err != nil {
		return err
	}
	if !totp.VerifyWithSkew(token, strings.TrimSpace(code), time.Now()) {
		return ErrTwoFactorCode
	}
	return nil
}

// CheckTwoFactorChange guards a settings save that turns two-factor on or off or
// replaces its key. The browser never gets the stored key back, so a blank one means keep it.
// Switching on needs a code of the new key, which proves an app holds it; anything else
// needs a code of the current one.
func (s *SettingService) CheckTwoFactorChange(next *entity.AllSetting, code string) error {
	enabled, err := s.GetTwoFactorEnable()
	if err != nil {
		return err
	}
	token, err := s.GetTwoFactorToken()
	if err != nil {
		return err
	}
	switch {
	case !next.TwoFactorEnable:
		next.TwoFactorToken = ""
		if !enabled {
			return nil
		}
	case next.TwoFactorToken == "":
		next.TwoFactorToken = token
	}
	if next.TwoFactorEnable == enabled && next.TwoFactorToken == token {
		return nil
	}
	if next.TwoFactorEnable && !totp.ValidSecret(next.TwoFactorToken) {
		return ErrTwoFactorSecret
	}
	key := next.TwoFactorToken
	if enabled && totp.ValidSecret(token) { // a broken stored key can only be replaced
		key = token
	} else if !next.TwoFactorEnable {
		return nil
	}
	if !totp.VerifyWithSkew(key, strings.TrimSpace(code), time.Now()) {
		return ErrTwoFactorCode
	}
	return nil
}

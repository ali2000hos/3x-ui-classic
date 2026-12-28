package service

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/xlzd/gotp"
)

func TestCheckTwoFactorChange(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	const old, fresh = "JBSWY3DPEHPK3PXP", "KRSXG5CTMVRXEZLU"
	code := func(key string) string { return gotp.NewDefaultTOTP(key).Now() }
	check := func(name string, enable bool, token, code string, want error, stored string) {
		t.Helper()
		next := &entity.AllSetting{TwoFactorEnable: enable, TwoFactorToken: token}
		if err := s.CheckTwoFactorChange(next, code); !errors.Is(err, want) {
			t.Error(name, err)
		} else if want == nil && next.TwoFactorToken != stored {
			t.Errorf("%s: token %q, want %q", name, next.TwoFactorToken, stored)
		}
	}
	check("off stays off", false, "", "", nil, "")
	check("on without code", true, fresh, "", ErrTwoFactorCode, "")
	check("on with broken key", true, "not base32!", "123456", ErrTwoFactorSecret, "")
	check("on with empty key", true, "", "123456", ErrTwoFactorSecret, "")
	check("on", true, fresh, code(fresh), nil, fresh)

	s.SetTwoFactorEnable(true)
	s.SetTwoFactorToken(old)
	check("plain save keeps the key", true, "", "", nil, old)
	check("off without code", false, "", "", ErrTwoFactorCode, "")
	check("off", false, "", code(old), nil, "")
	check("rebind with the new key's code", true, fresh, code(fresh), ErrTwoFactorCode, "")
	check("rebind", true, fresh, code(old), nil, fresh)
	if err := s.VerifyTwoFactor(""); !errors.Is(err, ErrTwoFactorCode) {
		t.Error("credentials change without code", err)
	}

	s.SetTwoFactorToken("") // a broken stored state can still be switched off
	check("broken off", false, "", "", nil, "")
}

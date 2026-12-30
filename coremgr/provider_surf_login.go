package coremgr

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"
)

const surfAuthAPI = "https://api.surfshark.com/v1"

var (
	errSurfLogin = errors.New("Surfshark device approval failed or expired")
	surfCode     = regexp.MustCompile("^[A-Za-z0-9]{6}$")
	surfOTP      = regexp.MustCompile("^[0-9]{6}$")
	surfBearer   = regexp.MustCompile("^[A-Za-z0-9._~+/-]+={0,2}$")
)

// The user approves a six-character device code on Surfshark's own page.
// Only the server retains the matching challenge and any temporary token.
func surfLogin(ctx context.Context, c *http.Client, f *providerFlow, answer string) (string, error) {
	if f.step != "" && !time.Now().Before(f.expires) {
		if f.stop != nil {
			f.stop()
		}
		return "", errSurfLogin
	}
	switch f.step {
	case "":
		if answer != "" {
			return "", errSurfLogin
		}
		var reply struct {
			Code, Hash   string
			ExpiresAfter json.Number
		}
		start := time.Now()
		status, err := loginJSON(ctx, c, http.MethodPost, surfAuthAPI+"/account/authorization/create", "", struct{}{}, &reply)
		seconds, parseErr := reply.ExpiresAfter.Int64()
		if err != nil || status != 200 && status != 201 || !surfCode.MatchString(reply.Code) ||
			reply.Hash == "" || len(reply.Hash) > 4096 || parseErr != nil || seconds <= 0 {
			return "", errSurfLogin
		}
		f.expires = start.Add(time.Duration(min(seconds, 300)) * time.Second)
		if !time.Now().Before(f.expires) {
			return "", errSurfLogin
		}
		f.url = "https://surfshark.com/login-code?login-code=" + reply.Code
		f.step, f.challenge = "approve", reply.Hash
		return f.url, nil
	case "approve":
		if answer != "confirmed" || f.challenge == "" {
			return "", errSurfLogin
		}
		var reply struct{ Token string }
		status, err := loginJSON(ctx, c, http.MethodPost, surfAuthAPI+"/auth/remote", "",
			map[string]string{"hash": f.challenge}, &reply)
		if status == http.StatusNotFound && err == nil && time.Now().Before(f.expires) {
			return f.url, nil
		}
		if err != nil || status != 200 && status != 201 && status != http.StatusLocked ||
			len(reply.Token) > 8192 || !surfBearer.MatchString(reply.Token) {
			return "", errSurfLogin
		}
		f.challenge, f.url = reply.Token, ""
		f.stop = func() {
			if f.challenge == "" {
				return
			}
			_ = surfLogout(c, f)
		}
		if !time.Now().Before(f.expires) {
			f.stop()
			return "", errSurfLogin
		}
		if status == http.StatusLocked {
			f.step = "need_totp"
			return "", nil
		}
	case "need_totp":
		if f.challenge == "" || !surfOTP.MatchString(answer) {
			return "", errSurfLogin
		}
		status, err := loginJSON(ctx, c, http.MethodPost, surfAuthAPI+"/auth/activate",
			"Bearer "+f.challenge, map[string]string{"otp": answer}, nil)
		if err != nil || status < 200 || status >= 300 {
			f.stop()
			return "", errSurfLogin
		}
	default:
		return "", errSurfLogin
	}

	var account struct {
		ServiceCredentials struct{ Username, Password string }
	}
	status, err := loginJSON(ctx, c, http.MethodGet, surfAuthAPI+"/account/users/me", "Bearer "+f.challenge, nil, &account)
	if !surfLogout(c, f) {
		return "", errors.New("Surfshark sign-out was not confirmed. Review active sessions in your account")
	}
	if err != nil || status != http.StatusOK || ctx.Err() != nil || !time.Now().Before(f.expires) {
		return "", errSurfLogin
	}
	raw, _ := json.Marshal(map[string]string{"username": account.ServiceCredentials.Username, "password": account.ServiceCredentials.Password})
	if _, err := providerCredentials(string(raw)); err != nil {
		return "", errors.New("Surfshark did not return valid OpenVPN credentials. Check the plan and manual setup in your account")
	}
	f.profile, f.step = string(raw), "done"
	return "", nil
}

// The browser request may already have been canceled. Still sign out once.
func surfLogout(c *http.Client, f *providerFlow) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	token := f.challenge
	f.challenge = ""
	status, err := loginJSON(ctx, c, http.MethodPost, surfAuthAPI+"/auth/logout", "Bearer "+token, struct{}{}, nil)
	return err == nil && status >= 200 && status < 300
}

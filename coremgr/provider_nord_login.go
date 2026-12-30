package coremgr

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const nordUsers = "https://api.nordvpn.com/v1/users/"

var errNordLogin = errors.New("NordVPN sign-in failed or expired. Start a new browser sign-in")
var nordExchangeCode = regexp.MustCompile("^[A-Za-z0-9+/_-]{40,200}={0,2}$")

// An exchange code is usable only with this sign-in's verifier. Never fetch
// the pasted URL or accept browser cookies or account passwords here.
func nordExchange(answer string) string {
	if len(answer) > 1024 {
		return ""
	}
	code := strings.TrimSpace(answer)
	if strings.HasPrefix(code, "nordvpn://login?") {
		values, err := url.ParseQuery(strings.TrimPrefix(code, "nordvpn://login?"))
		if err != nil || len(values["exchange_token"]) != 1 || strings.Contains(code, "#") {
			return ""
		}
		for key, v := range values {
			if key != "exchange_token" && (key != "action" || len(v) != 1 || v[0] != "login") {
				return ""
			}
		}
		code = values.Get("exchange_token")
	}
	if !nordExchangeCode.MatchString(code) {
		return ""
	}
	return code
}

// NordSecurity/nordvpn-linux core/authentication.go encodes both the random
// 24-byte verifier and its SHA-256 challenge in lowercase hexadecimal.
func nordLogin(ctx context.Context, c *http.Client, f *providerFlow, answer string) (string, error) {
	if f.expires.IsZero() || !time.Now().Before(f.expires) {
		return "", errNordLogin
	}
	if f.step == "" && answer == "" {
		var key [24]byte
		rand.Read(key[:])
		verifier := hex.EncodeToString(key[:])
		hash := sha256.Sum256([]byte(verifier))
		var result struct {
			Attempt string
			URI     string `json:"redirect_uri"`
		}
		status, err := loginJSON(ctx, c, http.MethodPost, nordUsers+"oauth/login", "", map[string]string{
			"challenge": hex.EncodeToString(hash[:]), "preferred_flow": "login", "redirect_flow": "default",
		}, &result)
		if err != nil || status != http.StatusOK || len(result.Attempt) != 36 || uuid.Validate(result.Attempt) != nil ||
			result.URI != nordUsers+"oauth/login-redirect?attempt="+result.Attempt {
			return "", errNordLogin
		}
		f.challenge, f.attempt, f.step = verifier, result.Attempt, "exchange"
		return result.URI, nil
	}
	if f.step != "exchange" || f.challenge == "" || f.attempt == "" {
		return "", errNordLogin
	}
	verifier, attempt := f.challenge, f.attempt
	f.challenge, f.attempt, f.url = "", "", ""
	code := nordExchange(answer)
	if code == "" {
		return "", errNordLogin
	}
	var session struct{ Token string }
	status, err := loginJSON(ctx, c, http.MethodPost, nordUsers+"oauth/token", "", map[string]string{
		"attempt": attempt, "verifier": verifier, "exchange_token": code,
	}, &session)
	if err != nil || status != http.StatusOK || session.Token == "" || len(session.Token) > 4096 || strings.ContainsAny(session.Token, " \r\n\t") {
		return "", errNordLogin
	}
	// Only the selected method’s secret enters the profile. Revoke the temporary
	// browser grant even when the lookup fails or the caller disconnects.
	auth := "Bearer token:" + session.Token
	var credentials struct {
		Username, Password string
		Key                string `json:"nordlynx_private_key"`
	}
	status, err = loginJSON(ctx, c, http.MethodGet, nordUsers+"services/credentials", auth, nil, &credentials)
	logout, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	rc, e := loginJSON(logout, c, http.MethodPost, nordUsers+"oauth/logout", auth, nil, nil)
	if e != nil || rc < 200 || rc >= 300 {
		return "", errors.New("NordVPN logout was not confirmed. Check active sessions in Nord Account")
	}
	if err != nil || status != http.StatusOK || ctx.Err() != nil || !time.Now().Before(f.expires) {
		return "", errNordLogin
	}
	if f.method == "wireguard" {
		if !nordWireGuardKey(credentials.Key) {
			return "", errNordWireGuard
		}
		f.profile, f.step = credentials.Key, "done"
		return "", nil
	}
	profile, _ := json.Marshal(map[string]string{"username": credentials.Username, "password": credentials.Password})
	if _, err := providerCredentials(string(profile)); err != nil {
		return "", errNordLogin
	}
	f.profile, f.step = string(profile), "done"
	return "", nil
}

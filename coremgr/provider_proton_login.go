package coremgr

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

const protonLoginAPI = "https://vpn-api.proton.me"

var errProtonLogin = errors.New("Proton VPN sign-in failed or additional verification is required")

// Identify this panel as a third-party client. Use the same public-only
// transport and no redirects as the other providers.
type protonLoginTransport struct {
	base http.RoundTripper
	uid  string
}

func (p *protonLoginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "vpn-api.proton.me" {
		return nil, errProtonLogin
	}
	r := req.Clone(req.Context())
	r.Header.Set("X-Pm-Appversion", "Other")
	r.Header.Set("User-Agent", "3X-UI Classic")
	if p.uid != "" {
		r.Header.Set("X-Pm-Uid", p.uid)
	}
	return p.base.RoundTrip(r)
}

// ProtonLogin asks for the account's existing VPN-only connection fields.
// Never retain a Proton account session to refresh these fields.
func ProtonLogin(ctx context.Context, client *http.Client, username, password, otp string) (name, secret string, err error) {
	return protonAuthorize(ctx, client, username, password, otp, nil)
}

func protonAuthorize(ctx context.Context, client *http.Client, username, password, otp string, plan *providerFlow) (name, secret string, err error) {
	if client == nil || username == "" || len(username) > 254 || strings.TrimSpace(username) != username ||
		strings.ContainsAny(username, "\r\n\x00") || password == "" || len(password) > 1024 ||
		otp != "" && (len(otp) != 6 || strings.Trim(otp, "0123456789") != "") {
		return "", "", errProtonLogin
	}
	c, t := protonClient(client, "")
	var info struct {
		Code, Version                                        int
		Username, Modulus, ServerEphemeral, Salt, SRPSession string
	}
	status, e := loginJSON(ctx, c, http.MethodPost, protonLoginAPI+"/auth/info", "", map[string]string{"Username": username}, &info)
	if e != nil || status != http.StatusOK || info.Code != 1000 || (info.Version != 3 && info.Version != 4) ||
		info.SRPSession == "" || len(info.SRPSession) > 1024 || len(info.Modulus) > 8192 || len(info.ServerEphemeral) != 344 || len(info.Salt) != 16 {
		return "", "", errProtonLogin
	}
	ephemeral, proof, expected, e := protonProofs(info.Version, info.Username, password, info.Salt, info.Modulus, info.ServerEphemeral)
	if e != nil {
		return "", "", e
	}
	request := map[string]string{
		"Username": username, "SRPSession": info.SRPSession,
		"ClientEphemeral": base64.StdEncoding.EncodeToString(ephemeral),
		"ClientProof":     base64.StdEncoding.EncodeToString(proof),
	}
	var session struct {
		Code int
		protonSession
		ServerProof string
		Scopes      []string
		TwoFactor   uint
		Factors     struct{ Enabled uint } `json:"2FA"`
	}
	status, e = loginJSON(ctx, c, http.MethodPost, protonLoginAPI+"/auth", "", request, &session)
	if e != nil || status != http.StatusOK || session.Code != 1000 || len(session.UID) > 256 || !firefoxToken.MatchString(session.UID) ||
		len(session.AccessToken) > 8192 || !firefoxToken.MatchString(session.AccessToken) {
		return "", "", errProtonLogin
	}
	t.uid = session.UID
	bearer := "Bearer " + session.AccessToken
	logout := func() error {
		// Browser cancellation must not leave the temporary account session open.
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return protonLogout(cleanup, c, bearer)
	}
	defer func() {
		if plan != nil && plan.stop != nil {
			return
		}
		if release := logout(); release != nil {
			name, secret, err = "", "", release
		}
	}()
	serverProof, e := base64.StdEncoding.DecodeString(session.ServerProof)
	if e != nil || subtle.ConstantTimeCompare(serverProof, expected) != 1 {
		return "", "", errProtonLogin
	}
	// Proton's Python client also checks for a pending twofactor scope.
	factors := session.TwoFactor | session.Factors.Enabled
	if factors == 0 && slices.Contains(session.Scopes, "twofactor") {
		factors = 1
	}
	if factors != 0 {
		if factors != 1 && factors != 3 {
			return "", "", errors.New("Proton requires a verification method this panel does not support")
		}
		if otp == "" {
			return "", "", errors.New("Proton requires an authenticator code. Enter the current six-digit code when signing in")
		}
		var verified struct {
			Code                      int
			AccessToken, RefreshToken string
			Scopes                    []string
		}
		status, e = loginJSON(ctx, c, http.MethodPost, protonLoginAPI+"/auth/2fa", bearer, map[string]string{"TwoFactorCode": otp}, &verified)
		if e != nil || status != http.StatusOK || verified.Code != 1000 {
			return "", "", errProtonLogin
		}
		if verified.AccessToken != "" {
			if len(verified.AccessToken) > 8192 || !firefoxToken.MatchString(verified.AccessToken) {
				return "", "", errProtonLogin
			}
			session.AccessToken = verified.AccessToken
			bearer = "Bearer " + verified.AccessToken
		}
		if verified.RefreshToken != "" {
			session.RefreshToken = verified.RefreshToken
		}
		session.Scopes = verified.Scopes
	}
	if !slices.Contains(session.Scopes, "vpn") || slices.Contains(session.Scopes, "twofactor") {
		return "", "", errProtonLogin
	}
	v, e := readProtonVPN(ctx, c, bearer)
	if e != nil || v.Password == password || v.Name == password {
		return "", "", errProtonLogin
	}
	if plan != nil {
		if !v.eligible() {
			return "", "", errProtonLogin
		}
		if plan.keepSession {
			if !session.valid() || password == session.UID || password == session.RefreshToken || password == session.AccessToken {
				return "", "", errProtonLogin
			}
			plan.session = session.encode()
		}
		catalog, e := fetchProtonPlan(ctx, c, bearer, plan.method, *v.MaxTier)
		if e != nil {
			return "", "", e
		}
		plan.planOwner, plan.plan = v.Name, catalog
		plan.client, plan.profile, plan.step = c, bearer, "done"
		plan.stop = func() { _ = logout(); plan.client = nil; plan.profile = ""; plan.session = ""; plan.stop = nil }
		return "", "", nil
	}
	raw, _ := json.Marshal(map[string]string{"username": v.Name, "password": v.Password})
	if _, err := providerCredentials(string(raw)); err != nil {
		return "", "", errProtonLogin
	}
	return v.Name, v.Password, nil
}

func protonClient(client *http.Client, uid string) (*http.Client, *protonLoginTransport) {
	c := *client
	t := &protonLoginTransport{base: c.Transport, uid: uid}
	if t.base == nil {
		t.base = http.DefaultTransport
	}
	c.Transport = t
	return &c, t
}

var errProtonAccess = errors.New("Proton access token expired")

type protonSession struct{ UID, AccessToken, RefreshToken string }

func (s protonSession) valid() bool {
	return len(s.UID) <= 256 && firefoxToken.MatchString(s.UID) && len(s.AccessToken) <= 8192 && firefoxToken.MatchString(s.AccessToken) && len(s.RefreshToken) <= 8192 && firefoxToken.MatchString(s.RefreshToken)
}
func (s protonSession) encode() string { raw, _ := json.Marshal(s); return string(raw) }

type protonVPN struct {
	Name, Password string
	Status         int
	MaxTier        *int
}

func (v protonVPN) eligible() bool {
	return v.Status == 1 && v.MaxTier != nil && *v.MaxTier >= 0 && *v.MaxTier <= 3 && strings.TrimSpace(v.Name) != "" && len(v.Name) <= 255
}

// ProtonVPN/python-proton-vpn-api-core, session/{fetcher,account}.py.
func readProtonVPN(ctx context.Context, c *http.Client, bearer string) (protonVPN, error) {
	var result struct {
		Code int
		VPN  protonVPN
	}
	status, e := loginJSON(ctx, c, http.MethodGet, protonLoginAPI+"/vpn/v2", bearer, nil, &result)
	if status == http.StatusUnauthorized {
		return protonVPN{}, errProtonAccess
	}
	if e != nil || status != http.StatusOK || result.Code != 1000 || ctx.Err() != nil {
		return protonVPN{}, errProtonLogin
	}
	return result.VPN, nil
}
func protonLogout(ctx context.Context, c *http.Client, bearer string) error {
	var result struct{ Code int }
	status, e := loginJSON(ctx, c, http.MethodDelete, protonLoginAPI+"/auth", bearer, nil, &result)
	if status == http.StatusUnauthorized {
		return errProtonAccess
	}
	if status != http.StatusNoContent && (e != nil || status != http.StatusOK || result.Code != 1000) {
		return errors.New("Proton sign-out was not confirmed. Review active sessions in your account")
	}
	return nil
}

// ProtonVPN/python-proton-core proton/session/api.py, async_refresh.
// RedirectURI is a protocol field only. All requests stay on vpn-api.proton.me.
func (s *protonSession) rotate(ctx context.Context, c *http.Client) error {
	var reply struct {
		Code int
		protonSession
		Scopes []string
	}
	status, err := loginJSON(ctx, c, http.MethodPost, protonLoginAPI+"/auth/refresh", "Bearer "+s.AccessToken, map[string]string{
		"ResponseType": "token", "GrantType": "refresh_token", "RefreshToken": s.RefreshToken, "RedirectURI": "http://protonmail.ch",
	}, &reply)
	if status == 400 || status == 401 || status == 422 {
		return errSessionExpired
	}
	if err != nil || status != 200 || reply.Code != 1000 {
		return errProtonLogin
	}
	if reply.UID == "" {
		reply.UID = s.UID
	}
	if !reply.valid() || reply.UID != s.UID || !slices.Contains(reply.Scopes, "vpn") || slices.Contains(reply.Scopes, "twofactor") {
		return errSessionExpired
	}
	*s = reply.protonSession
	return nil
}

func syncProtonPlan(ctx context.Context, client *http.Client, i Instance, logout bool) (string, string, error) {
	raw := i.Options["planSession"]
	var s protonSession
	if client == nil || !planMethod(i) || i.Options["provider"] != "proton" {
		return "", raw, errProtonLogin
	}
	if !providerJSON(raw, &s) || !s.valid() {
		return "", "", errSessionExpired
	}
	c, _ := protonClient(client, s.UID)
	fetch := func() (string, error) {
		bearer := "Bearer " + s.AccessToken
		v, err := readProtonVPN(ctx, c, bearer)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(v.Name) == "" {
			return "", errProtonLogin
		}
		if planID(v.Name) != i.Options["planOwner"] {
			if logout {
				return "", errProtonLogin
			}
			return "", errSessionExpired
		}
		if logout {
			return "", protonLogout(ctx, c, bearer)
		}
		if !v.eligible() {
			return "", errWGPlan
		}
		return fetchProtonPlan(ctx, c, bearer, i.Options["method"], *v.MaxTier)
	}
	plan, err := fetch()
	if err == errProtonAccess {
		if err = s.rotate(ctx, c); err == nil {
			// Persist the rotated pair even if the subsequent list fetch fails.
			raw = s.encode()
			plan, err = fetch()
		}
	}
	if err == errSessionExpired {
		return "", "", err
	}
	if logout && err == nil {
		return "", "", nil
	}
	return plan, raw, err
}

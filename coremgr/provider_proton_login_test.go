//go:build !s390x

package coremgr

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	srp "github.com/ProtonMail/go-srp"
)

// Public signed test modulus from ProtonMail/go-srp v0.0.7, srp_test.go.
// All account secrets and both sides of each exchange are generated locally.
const protonTestSignedModulus = `-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==
-----BEGIN PGP SIGNATURE-----
Version: ProtonMail
Comment: https://protonmail.com

wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa
GO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N
kvNM7qIK
=q6vu
-----END PGP SIGNATURE-----`

func TestProtonLogin(t *testing.T) {
	const user = "test@example.invalid"
	const code = "001234"
	pass, service := rand.Text(), rand.Text()
	salt, err := srp.RandomBytes(10)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := srp.NewAuthForVerifier([]byte(pass), protonTestSignedModulus, salt)
	if err != nil {
		t.Fatal(err)
	}
	passwordVerifier, err := verifier.GenerateVerifier(2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []string{"direct", "plan", "retained", "totp", "scope-otp", "captcha", "wrong-proof", "missing-code", "security-key", "no-scope", "primary-password", "logout-failed", "interrupted"} {
		t.Run(test, func(t *testing.T) {
			server, err := srp.NewServerFromSigned(protonTestSignedModulus, passwordVerifier, 2048)
			if err != nil {
				t.Fatal(err)
			}
			challenge, err := server.GenerateChallenge()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			uid, access, refresh := rand.Text(), rand.Text(), rand.Text()
			isPlan := test == "plan" || test == "retained"
			logouts, accounts, verified := 0, 0, 0
			transport := transferStub(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Host != "vpn-api.proton.me" || req.URL.RawQuery != "" && req.URL.String() != protonPlanURL || req.Header.Get("X-Pm-Appversion") != "Other" || req.Header.Get("Cookie") != "" {
					t.Fatal("unexpected auth source")
				}
				body := map[string]string{}
				if req.Body != nil && req.Body != http.NoBody {
					raw, err := io.ReadAll(req.Body)
					if err != nil || strings.Contains(string(raw), pass) || json.Unmarshal(raw, &body) != nil {
						t.Fatal("invalid body or exposed password")
					}
				}
				id, auth := req.Header.Get("X-Pm-Uid"), req.Header.Get("Authorization")
				if req.Method == "POST" && (req.URL.Path == "/auth/info" || req.URL.Path == "/auth") {
					if id != "" || auth != "" || body["Username"] != user {
						t.Fatal("unexpected sign-in credentials")
					}
				} else if id != uid || auth != "Bearer "+access {
					t.Fatal("wrong session")
				}
				reply := map[string]any{"Code": 1000}
				status := http.StatusOK
				switch req.Method + " " + req.URL.Path {
				case "POST /auth/info":
					if len(body) != 1 {
						t.Fatal("unexpected account info fields")
					}
					if test == "captcha" {
						status = 422
						reply = map[string]any{"Code": 9001, "Error": access}
						break
					}
					reply["Version"] = 4
					reply["Username"] = "test"
					reply["SRPSession"] = "fixture"
					reply["Salt"] = base64.StdEncoding.EncodeToString(salt)
					reply["Modulus"] = protonTestSignedModulus
					reply["ServerEphemeral"] = base64.StdEncoding.EncodeToString(challenge)
				case "POST /auth":
					if len(body) != 4 || body["SRPSession"] != "fixture" {
						t.Fatal("wrong SRP session")
					}
					ephemeral, _ := base64.StdEncoding.DecodeString(body["ClientEphemeral"])
					proof, _ := base64.StdEncoding.DecodeString(body["ClientProof"])
					result, err := server.VerifyProofs(ephemeral, proof)
					if err != nil {
						t.Fatal("official verifier rejected client")
					}
					if test == "wrong-proof" {
						result = nil
					}
					reply["ServerProof"] = base64.StdEncoding.EncodeToString(result)
					reply["AccessToken"], reply["UID"], reply["RefreshToken"] = access, uid, refresh
					switch test {
					case "plan", "retained", "totp", "missing-code":
						reply["2FA"] = map[string]int{"Enabled": 1}
					case "scope-otp":
						reply["Scopes"] = []string{"twofactor"}
					case "security-key":
						reply["TwoFactor"] = 2
					case "no-scope":
						reply["Scopes"] = []string{"self"}
					default:
						reply["Scopes"] = []string{"vpn"}
					}
				case "POST /auth/2fa":
					verified++
					if (!isPlan && test != "totp" && test != "scope-otp") || body["TwoFactorCode"] != code || len(body) != 1 {
						t.Fatal("unexpected second factor")
					}
					if isPlan || test == "totp" {
						access = rand.Text()
						refresh = rand.Text()
						reply["AccessToken"], reply["RefreshToken"] = access, refresh
					}
					reply["Scopes"] = []string{"vpn"}
				case "GET /vpn/v2":
					accounts++
					if test == "interrupted" {
						cancel()
						return nil, ctx.Err()
					}
					password := service
					if test == "primary-password" {
						password = pass
					}
					reply["VPN"] = map[string]any{"Name": "vpn-user", "Password": password, "MaxTier": 0, "Status": 1}
				case "GET /vpn/v1/logicals":
					if !isPlan || verified != 1 || accounts != 1 {
						t.Fatal("plan must use completed VPN login")
					}
					reply["LogicalServers"] = protonPlanTestRows(t)
				case "DELETE /auth":
					logouts++
					if req.Context().Err() != nil {
						t.Fatal("logout context canceled")
					}
					if test == "logout-failed" {
						status = 503
						reply["Error"] = access
					}
				default:
					t.Fatal("unexpected endpoint")
				}
				raw, _ := json.Marshal(reply)
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
			})
			otp := code
			if test == "missing-code" {
				otp = ""
			}
			if isPlan {
				m := &Manager{}
				defer m.Close()
				i := Instance{Kind: VPN, Name: "test", Options: map[string]string{"provider": "proton", "method": "wireguard"}}
				c := &http.Client{Transport: transport}
				owner := [32]byte{1}
				login := ProviderLogin{Email: user, Password: pass, Code: otp}
				if test == "retained" {
					login.KeepSession = true
					login.SyncHours = 6
				}
				msg, e := m.BrowserSignIn(ctx, owner, login, i, "protonLogin", "", c)
				var view struct{ ID, Step string }
				if e != nil || json.Unmarshal([]byte(msg), &view) != nil || view.ID == "" || view.Step != "done" || strings.Contains(msg, access) || strings.Contains(msg, pass) {
					t.Fatal("no authorized plan", e)
				}
				f := m.protonLogin.current
				if strings.Contains(msg, refresh) || f.keepSession != login.KeepSession || f.syncHours != login.SyncHours || (!login.KeepSession && f.session != "") || (login.KeepSession && f.session != (protonSession{uid, access, refresh}).encode()) {
					t.Fatal("wrong session retention or exposed credential")
				}
				login = ProviderLogin{ID: view.ID}
				if _, e = m.BrowserSignIn(ctx, owner, ProviderLogin{ID: view.ID, KeepSession: true}, i, "providerRelays", "locations", c); e == nil {
					t.Fatal("retention changed after sign-in")
				}
				if _, e = m.BrowserSignIn(ctx, [32]byte{2}, login, i, "providerRelays", "locations", c); e == nil {
					t.Fatal("shared across owners")
				}
				i.Name = "another"
				if _, e = m.BrowserSignIn(ctx, owner, login, i, "providerRelays", "locations", c); e == nil {
					t.Fatal("shared across profiles")
				}
				i.Name = "test"
				msg, e = m.BrowserSignIn(ctx, owner, login, i, "providerRelays", "locations", c)
				var rows []RelayLocation
				if e != nil || json.Unmarshal([]byte(msg), &rows) != nil || len(rows) != 1 || rows[0].Host != "192.0.2.1" || strings.Contains(msg, "Key") || logouts != 0 {
					t.Fatal("unexpected list", e)
				}
				login.Cancel = true
				if _, e = m.BrowserSignIn(ctx, owner, login, i, "protonLogin", "", c); e != nil || logouts != 1 || m.protonLogin.current != nil || f.session != "" {
					t.Fatal("session retained", e)
				}
				return
			}
			name, secret, err := ProtonLogin(ctx, &http.Client{Transport: transport}, user, pass, otp)
			success := test == "direct" || test == "totp" || test == "scope-otp"
			if success {
				if err != nil || name != "vpn-user" || secret != service {
					t.Fatal("provisioning failed", err)
				}
			} else if err == nil || name != "" || secret != "" || strings.Contains(err.Error(), access) || strings.Contains(err.Error(), pass) {
				t.Fatal("invalid profile or leaked data")
			}
			if (logouts == 1) != (test != "captcha") || logouts > 1 || (verified == 1) != (test == "totp" || test == "scope-otp") || verified > 1 {
				t.Fatal("incorrect authorization lifecycle")
			}
			if (accounts == 1) != (success || test == "primary-password" || test == "logout-failed" || test == "interrupted") || accounts > 1 {
				t.Fatal("VPN request without verified login")
			}
		})
	}
}

func TestProtonSessionSync(t *testing.T) {
	for _, test := range []string{"active", "expired", "list-401", "list-down", "rate-limit", "wrong-account", "scope", "uid", "invalid", "logout", "logout-down", "logout-expired"} {
		t.Run(test, func(t *testing.T) {
			old := protonSession{rand.Text(), rand.Text(), rand.Text()}
			next := protonSession{old.UID, rand.Text(), rand.Text()}
			i := Instance{Kind: VPN, Options: map[string]string{"provider": "proton", "method": "wireguard", "planOwner": planID("my-vpn"), "planSession": old.encode()}}
			logout := strings.HasPrefix(test, "logout")
			rotated, listed, deleted := false, false, false
			c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
				token := old.AccessToken
				if rotated {
					token = next.AccessToken
				}
				if r.URL.Scheme != "https" || r.URL.Host != "vpn-api.proton.me" || r.Header.Get("X-Pm-Uid") != old.UID || r.Header.Get("Authorization") != "Bearer "+token {
					t.Fatal("unexpected auth")
				}
				response := map[string]any{"Code": 1000}
				status := 200
				switch r.Method + " " + r.URL.Path {
				case "GET /vpn/v2":
					if !rotated && test != "active" && test != "wrong-account" && test != "list-401" && test != "logout" && test != "logout-down" {
						status = 401
					}
					name := "my-vpn"
					if test == "wrong-account" {
						name = "other-vpn"
					}
					response["VPN"] = map[string]any{"Name": name, "Status": 1, "MaxTier": 0}
				case "POST /auth/refresh":
					var req map[string]string
					if rotated || json.NewDecoder(r.Body).Decode(&req) != nil || len(req) != 4 || req["RefreshToken"] != old.RefreshToken || req["ResponseType"] != "token" || req["GrantType"] != "refresh_token" || req["RedirectURI"] != "http://protonmail.ch" {
						t.Fatal("unexpected refresh")
					}
					rotated = true
					response["AccessToken"], response["RefreshToken"], response["Scopes"] = next.AccessToken, next.RefreshToken, []string{"vpn"}
					switch test {
					case "invalid":
						status = 422
					case "rate-limit":
						status = 429
					case "scope":
						response["Scopes"] = []string{"vpn", "twofactor"}
					case "uid":
						response["UID"] = rand.Text()
					}
				case "GET /vpn/v1/logicals":
					if logout || test == "wrong-account" {
						t.Fatal("unbound catalog")
					}
					listed = true
					if test == "list-401" && !rotated {
						status = 401
					}
					if test == "list-down" {
						status = 503
					}
					response["LogicalServers"] = protonPlanTestRows(t)
				case "DELETE /auth":
					if !logout {
						t.Fatal("unexpected logout")
					}
					deleted = true
					if test == "logout-down" {
						status = 503
					}
				default:
					t.Fatal("unexpected endpoint")
				}
				raw, _ := json.Marshal(response)
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
			})}
			plan, session, err := syncProtonPlan(t.Context(), c, i, logout)
			if err != nil && (plan != "" || strings.Contains(err.Error(), old.AccessToken) || strings.Contains(err.Error(), next.RefreshToken)) {
				t.Fatal("unsafe error")
			}
			switch test {
			case "wrong-account", "scope", "invalid", "uid":
				if err != errSessionExpired || listed || session != "" {
					t.Fatal("expected expired session", err)
				}
			case "rate-limit", "logout-down", "list-down":
				want := old.encode()
				if test == "list-down" {
					want = next.encode()
				}
				if err == nil || err == errSessionExpired || session != want {
					t.Fatal("lost credentials after temporary failure", err)
				}
			case "logout", "logout-expired":
				if err != nil || session != "" || !deleted || plan != "" {
					t.Fatal("session not signed out", err)
				}
			default:
				rows, e := wgPlanPeers(plan)
				want := next.encode()
				if test == "active" {
					want = old.encode()
				}
				if e != nil || err != nil || !listed || len(rows) != 1 || session != want {
					t.Fatal("expected free-only list", err, e)
				}
			}
		})
	}
}

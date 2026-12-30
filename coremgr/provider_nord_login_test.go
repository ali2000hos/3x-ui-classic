package coremgr

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

func TestNordExchange(t *testing.T) {
	code := rand.Text() + rand.Text() + "+/=="
	link := "nordvpn://login?action=login&exchange_token=" + url.QueryEscape(code)
	if nordExchange(code) != code || nordExchange(link) != code {
		t.Fatal("valid callback rejected")
	}
	for _, input := range []string{"", "short", "https://example.org/?exchange_token=" + code, "nordvpn://login?status=error&exchange_token=" + code, link + "&exchange_token=" + code, link + "#fragment", link + "&action=login", link + "&redirect=https://example.org", strings.Replace(link, "login?", "login@evil.invalid?", 1), strings.Replace(link, "action=login", "action=register", 1)} {
		if nordExchange(input) != "" {
			t.Fatal("accepted invalid callback")
		}
	}
}

func TestNordBrowser(t *testing.T) {
	for _, scenario := range []string{"success", "wireguard", "missing-key", "redirect", "attempt", "expired", "exchange", "credentials", "invalid", "cancelled", "logout"} {
		t.Run(scenario, func(t *testing.T) {
			m, err := New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			instance := nordFixture()
			delete(instance.Options, "extra")
			key, _, err := wireguard.GenerateWireguardKeypair()
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "wireguard" || scenario == "missing-key" {
				instance.Options["method"] = "wireguard"
			}
			owner := [32]byte{1}
			attempt := uuid.NewString()
			uri := nordUsers + "oauth/login-redirect?attempt=" + attempt
			code, token, pass := rand.Text()+rand.Text(), rand.Text(), rand.Text()
			var proof string
			var calls int
			client := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Host != "api.nordvpn.com" || req.URL.Scheme != "https" || req.URL.RawQuery != "" || req.Header.Get("Cookie") != "" {
					t.Fatal("invalid origin")
				}
				auth := req.Header.Get("Authorization")
				var in map[string]string
				if calls < 3 {
					if req.Method != "POST" || auth != "" || json.NewDecoder(req.Body).Decode(&in) != nil {
						t.Fatal("invalid login request")
					}
				} else if auth != "Bearer token:"+token {
					t.Fatal("unexpected session")
				}
				status, body := 200, ""
				switch calls {
				case 1:
					if req.URL.String() != nordUsers+"oauth/login" || len(in) != 3 || in["preferred_flow"] != "login" || in["redirect_flow"] != "default" || len(in["challenge"]) != 64 {
						t.Fatal("login contract")
					}
					proof = in["challenge"]
					target := uri
					if scenario == "redirect" {
						target = strings.Replace(uri, "api.nordvpn.com", "api.nordvpn.com.example.org", 1)
					}
					if scenario == "attempt" {
						target += uuid.NewString()
					}
					body = fmt.Sprintf(`{"attempt":%q,"redirect_uri":%q}`, attempt, target)
				case 2:
					h := sha256.Sum256([]byte(in["verifier"]))
					if req.URL.String() != nordUsers+"oauth/token" || len(in) != 3 || len(in["verifier"]) != 48 || hex.EncodeToString(h[:]) != proof || in["attempt"] != attempt || in["exchange_token"] != code {
						t.Fatal("unbound proof")
					}
					body = fmt.Sprintf(`{"token":%q}`, token)
					if scenario == "exchange" {
						status = 400
					}
				case 3:
					if req.URL.String() != nordUsers+"services/credentials" || req.Method != "GET" {
						t.Fatal("unexpected lookup")
					}
					body = fmt.Sprintf(`{"username":"fixture","password":%q,"nordlynx_private_key":%q}`, pass, token)
					switch scenario {
					case "wireguard":
						body = fmt.Sprintf(`{"username":"fixture","password":%q,"nordlynx_private_key":%q}`, pass, key)
					case "credentials":
						status = 403
					case "invalid":
						body = `{"username":"fixture"}`
					case "cancelled":
						cancel()
					}
				case 4:
					if req.URL.String() != nordUsers+"oauth/logout" || req.Method != "POST" || req.Context().Err() != nil {
						t.Fatal("expected independent logout")
					}
					status = 204
					if scenario == "logout" {
						status = 503
					}
				default:
					t.Fatal("unexpected retry")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			run := func(who [32]byte, a ProviderLogin) (string, error) {
				out, err := m.BrowserSignIn(ctx, who, a, instance, "nordLogin", "", client)
				for _, value := range []string{token, pass, code, proof, key} {
					if value != "" && strings.Contains(out+fmt.Sprint(err), value) {
						t.Fatal("exposed credential")
					}
				}
				return out, err
			}
			first, err := run(owner, ProviderLogin{})
			if scenario == "redirect" || scenario == "attempt" {
				if err == nil || calls != 1 || first != "" {
					t.Fatal("accepted invalid redirect")
				}
				return
			}
			var result struct{ ID, Step, URL string }
			if err != nil || json.Unmarshal([]byte(first), &result) != nil || result.Step != "exchange" || result.ID == "" || result.URL != uri {
				t.Fatal("incorrect start", err)
			}
			input := ProviderLogin{ID: result.ID, Answer: "nordvpn://login?action=login&exchange_token=" + url.QueryEscape(code)}
			if _, err = run([32]byte{2}, input); err == nil || calls != 1 {
				t.Fatal("allowed another panel session")
			}
			if scenario == "wireguard" {
				instance.Options["method"] = "openvpn"
				if _, err = run(owner, input); err == nil || calls != 1 {
					t.Fatal("method switch allowed")
				}
				instance.Options["method"] = "wireguard"
			}
			if scenario == "expired" {
				m.nordLogin.current.expires = time.Now().Add(-time.Second)
			}
			out, err := run(owner, input)
			if scenario == "wireguard" {
				if err != nil || !strings.Contains(out, "done") || m.nordLogin.current == nil || m.nordLogin.current.profile != key {
					t.Fatal("wrong wireguard credentials", err)
				}
			} else if scenario == "success" {
				f := m.nordLogin.current
				if err != nil || !strings.Contains(out, "done") || f == nil || f.challenge != "" || f.attempt != "" || strings.Contains(f.profile, token) || !strings.Contains(f.profile, pass) {
					t.Fatal("unexpected saved fields", err)
				}
			} else if err == nil || m.nordLogin.current != nil {
				t.Fatal("failed authorization remained usable")
			}
			if _, err = run(owner, input); err == nil {
				t.Fatal("allowed replay")
			}
			expected := 4
			if scenario == "expired" {
				expected = 1
			}
			if scenario == "exchange" {
				expected = 2
			}
			if calls != expected {
				t.Fatal("unexpected request count", calls)
			}
		})
	}
}

func TestProviderLoginIsolation(t *testing.T) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := nordFixture()
	delete(i.Options, "extra")
	admin := [32]byte{1}
	creds := ProviderLogin{Email: "test@example.invalid", Password: rand.Text(), Code: "123456"}
	calls := 0
	client := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "vpn-api.proton.me" || r.URL.Path != "/auth/info" {
			t.Fatal("wrong provider")
		}
		return nil, io.EOF
	})}
	for _, p := range []string{"nord", "surfshark", "proton"} {
		i.Options["provider"] = p
		for _, action := range []string{"providerCreate", "providerRelays", "surfsharkLogin", "nordLogin", "protonLogin"} {
			out, err := m.BrowserSignIn(t.Context(), admin, creds, i, action, "", client)
			if err == nil || out != "" || strings.Contains(err.Error(), creds.Password) {
				t.Fatal("unexpected response")
			}
			if p == "proton" && action == "protonLogin" {
				continue
			}
			if calls != 0 {
				t.Fatal("unexpected attempt")
			}
		}
	}
	if calls != 1 || m.protonLogin.current != nil {
		t.Fatal("failed attempt retained")
	}
}

func TestNordWireGuard(t *testing.T) {
	key, peer, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	data := fmt.Sprintf(`[{"hostname":"de1.nordvpn.com","status":"online","station":"192.0.2.1","locations":[{"country":{"code":"DE","city":{"dns_name":"frankfurt"}}}],"technologies":[{"identifier":"wireguard_udp","pivot":{"status":"online"},"metadata":[{"name":"public_key","value":%q}]}]}]`, peer)
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != nordWireGuardCatalog || len(r.Header) > 0 || r.Body != nil {
			t.Fatal("unexpected authenticated request")
		}
		return testArchive(data).RoundTrip(r)
	})}
	list, err := ListNordWireGuardRelays(t.Context(), c)
	if err != nil || len(list) != 1 || list[0] != "de1.nordvpn.com" {
		t.Fatal("catalog", err)
	}
	i := nordFixture()
	i.Options["method"] = "wireguard"
	i.Options["extra"] = key
	next, err := provisionNordWireGuard(t.Context(), c, i, list[0])
	if err != nil || next.Options["extra"] != "" || next.Options["country"] != "de" || next.Options["city"] != "frankfurt" || !strings.Contains(next.Options["profile"], "192.0.2.1:51820") || i.Options["profile"] != "" {
		t.Fatal("provision failed", err)
	}
	if _, err = provisionNordWireGuard(t.Context(), c, i, "de2.nordvpn.com"); err == nil {
		t.Fatal("unlisted relay")
	}
	for _, bad := range []string{strings.Replace(data, peer, "invalid", 1), strings.Replace(data, "192.0.2.1", "127.0.0.1", 1), strings.Replace(data, "wireguard_udp", "openvpn_udp", 1), strings.ReplaceAll(data, "online", "offline")} {
		if _, err := ListNordWireGuardRelays(t.Context(), &http.Client{Transport: testArchive(bad)}); err == nil {
			t.Fatal("invalid relay accepted")
		}
	}
	raw, _, err := providerConfig(next, false)
	var cfg map[string]any
	if err != nil || json.Unmarshal([]byte(raw), &cfg) != nil {
		t.Fatal("invalid wireguard profile", err)
	}
	providerTestCore(t, "check", cfg)
}

func TestBrowserSignInRestart(t *testing.T) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := nordFixture()
	delete(i.Options, "extra")
	client := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		attempt := uuid.NewString()
		return testArchive(fmt.Sprintf(`{"attempt":%q,"redirect_uri":%q}`, attempt, nordUsers+"oauth/login-redirect?attempt="+attempt)).RoundTrip(r)
	})}
	start := func(owner byte) error {
		_, err := m.BrowserSignIn(t.Context(), [32]byte{owner}, ProviderLogin{}, i, "nordLogin", "", client)
		return err
	}
	if err = start(1); err != nil {
		t.Fatal(err)
	}
	first := m.nordLogin.current
	if start(2) == nil || m.nordLogin.current != first {
		t.Fatal("another admin replaced a pending sign-in")
	}
	if _, err = m.BrowserSignIn(t.Context(), [32]byte{1}, ProviderLogin{}, i, "providerRelays", "", client); err == nil || m.nordLogin.current != first {
		t.Fatal("unrelated request replaced a pending sign-in")
	}
	if err = start(1); err != nil || m.nordLogin.current == nil || m.nordLogin.current == first {
		t.Fatal("reloaded page could not start again", err)
	}
}

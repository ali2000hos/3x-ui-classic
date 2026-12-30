package coremgr

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"time"
)

// Only provider adapters supply targets. Never pass a browser cookie jar,
// follow a redirect with credentials or reflect a remote error body.
func loginJSON(ctx context.Context, c *http.Client, method, target, authorization string, body, resp any) (int, error) {
	bad := errors.New("provider authorization endpoint unavailable")
	var payload io.Reader
	var err error
	if body != nil {
		var data []byte
		data, err = json.Marshal(body)
		payload = bytes.NewReader(data)
		if err != nil {
			return 0, bad
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, payload)
	if err != nil || c == nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return 0, bad
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	client := *c
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(req)
	if err != nil {
		return 0, bad
	}
	defer response.Body.Close()
	code := response.StatusCode
	if code >= 300 && code < 400 {
		return code, bad
	}
	if resp == nil || code >= 400 && code != http.StatusLocked {
		return code, nil
	}
	limit := 1 << 20
	if target == protonPlanURL {
		limit = 48 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, resp) != nil {
		return code, bad
	}
	return code, nil
}

// The one-time approval belongs to one admin session and one provider.
// Only service credentials survive the final explicit profile save.
func (m *Manager) BrowserSignIn(ctx context.Context, owner [32]byte, a ProviderLogin, i Instance, action, relay string, c *http.Client) (string, error) {
	bad := errors.New("invalid or expired VPN browser sign-in")
	provider, method := i.Options["provider"], i.Options["method"]
	protonWG := provider == "proton" && (method == "wireguard" || method == "wg-tcp")
	if protonWG && !valid.MatchString(i.Name) {
		return "", bad
	}
	wireguard := provider == "nord" && method == "wireguard" || protonWG
	if i.Kind != VPN || (!wireguard && method != "openvpn") || i.Options["extra"] != "" || i.Options["profile"] != "" || owner == ([32]byte{}) || len(a.Answer) > 4096 {
		return "", bad
	}
	if (a.KeepSession || a.SyncHours != 0) && (!protonWG || a.ID != "" || !a.KeepSession || !ValidSyncHours(a.SyncHours) || action != "protonLogin") {
		return "", bad
	}
	initial := a == (ProviderLogin{})
	if provider == "proton" && action == "protonLogin" && a.ID == "" {
		initial = a.Email != "" && a.Password != "" && !a.Cancel && a.Answer == ""
	} else if a.Email != "" || a.Password != "" || a.Code != "" {
		return "", bad
	}
	s, advance, list, provision := &m.nordLogin, nordLogin, ListNordRelays, ProvisionNord
	switch provider {
	case "surfshark":
		s, advance, list, provision = &m.surfLogin, surfLogin, ListSurfsharkRelays, ProvisionSurfshark
	case "proton":
		s, list, provision = &m.protonLogin, ListProtonRelays, ProvisionProton
		advance = func(ctx context.Context, c *http.Client, f *providerFlow, _ string) (string, error) {
			if protonWG {
				f.base, f.keepSession, f.syncHours = i.Name, a.KeepSession, a.SyncHours
				_, _, e := protonAuthorize(ctx, c, a.Email, a.Password, a.Code, f)
				return "", e
			}
			user, pass, err := ProtonLogin(ctx, c, a.Email, a.Password, a.Code)
			if err != nil {
				return "", err
			}
			if pass == a.Password {
				return "", bad
			}
			data, _ := json.Marshal(map[string]string{"username": user, "password": pass})
			f.profile, f.step = string(data), "done"
			return "", nil
		}
	case "nord":
		if wireguard {
			list, provision = ListNordWireGuardRelays, provisionNordWireGuard
		}
	default:
		return "", bad
	}
	if !s.TryLock() {
		return "", errors.New("provider sign-in in progress")
	}
	defer s.Unlock()
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return "", bad
	}
	if s.current != nil && !time.Now().Before(s.current.expires) {
		s.clear()
	}
	if initial && action == provider+"Login" {
		if err := s.restart(owner); err != nil {
			return "", err
		}
	}
	f := s.current
	if f == nil {
		if !initial || action != provider+"Login" {
			return "", bad
		}
		f = &providerFlow{method: method, owner: owner, id: rand.Text(), expires: time.Now().Add(5 * time.Minute)}
		s.remember(f)
	} else if f.owner != owner || f.id != a.ID || f.method != method || protonWG && f.base != i.Name {
		return "", bad
	}
	if action == provider+"Login" {
		if a.Cancel {
			s.clear()
			return "", nil
		}
		if f.step == "done" {
			return "", bad
		}
		link, err := advance(ctx, c, f, a.Answer)
		if err != nil || ctx.Err() != nil {
			s.clear()
			if err != nil {
				return "", err
			}
			return "", bad
		}
		if f.step == "done" {
			if !wireguard {
				_, err = providerCredentials(f.profile)
			}
			if err != nil {
				s.clear()
				return "", bad
			}
			f.challenge, f.attempt, f.url, link = "", "", "", ""
			f.expires = time.Now().Add(5 * time.Minute)
		}
		out, _ := json.Marshal(map[string]string{"ID": f.id, "Step": f.step, "URL": link})
		return string(out), nil
	}
	if f.step != "done" || a != (ProviderLogin{ID: f.id}) {
		return "", bad
	}
	if protonWG {
		if action == "providerRelays" {
			return wgPlanLocations(f.plan, relay == "locations")
		}
		if action != "providerCreate" && action != "providerRefresh" {
			return "", bad
		}
		if err := m.checkPlanSave(action, i); err != nil {
			return "", err
		}
		defer s.clear()
		return m.saveProtonPlan(ctx, action, i, f, relay)
	}
	switch action {
	case "providerRelays":
		if provider == "nord" && relay == "locations" {
			rows, err := ListNordLocations(ctx, c, method)
			if err != nil {
				return "", err
			}
			data, _ := json.Marshal(rows)
			return string(data), nil
		}
		hosts, err := list(ctx, c)
		if err != nil {
			return "", err
		}
		data, _ := json.Marshal(hosts)
		return string(data), nil
	case "providerCreate":
		if err := m.CheckProviderCreate(i); err != nil {
			return "", err
		}
		i.Options = maps.Clone(i.Options)
		i.Options["extra"] = f.profile
		next, err := provision(ctx, c, i, relay)
		if err != nil {
			return "", err
		}
		result, err := m.ConfirmedAction("create", next, true)
		if err == nil {
			s.clear()
		}
		return result, err
	}
	return "", bad
}

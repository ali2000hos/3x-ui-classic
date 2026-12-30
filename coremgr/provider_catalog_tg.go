package coremgr

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// The opt-in lives in encrypted extra. Neither the account password nor
// the registration metadata belongs in a WireGuard configuration.
type tgRegistration struct {
	AllowRegistration   bool
	Source, Credentials string
}

func ProvisionTorGuardDynamic(ctx context.Context, c *http.Client, base Instance, relay string) (Instance, error) {
	if base.Options["method"] != "wireguard" {
		return Instance{}, errTGRegistration
	}
	i, err := ProvisionTorGuard(ctx, c, base, relay)
	if err != nil {
		return Instance{}, err
	}
	b, err := json.Marshal(tgRegistration{true, relay, base.Options["extra"]})
	if err != nil {
		return Instance{}, err
	}
	i.Options["extra"] = string(b)
	return i, nil
}

var errTGRegistration = errors.New("automatic TorGuard registration unavailable or cooling down")

func tgConsent(i Instance) (tgRegistration, bool) {
	var a tgRegistration
	if i.Kind != VPN || i.Options["provider"] != "torguard" || i.Options["method"] != "wireguard" || i.Options["profile"] == "" || i.Options["revoked"] != "" || !providerJSON(i.Options["extra"], &a) || !a.AllowRegistration || a.Source == "" || len(a.Source) > 96 {
		return tgRegistration{}, false
	}
	creds, err := providerCredentials(a.Credentials)
	return a, err == nil && !strings.Contains(creds.Username, ":")
}

func tgDynamicSupported(i Instance) bool {
	_, ok := tgConsent(i)
	return ok
}

// Share the registration budget across both modes and profile aliases.
// A denied, rate-limited or uncertain registration stops the entire burst.
type tgWindow struct {
	until time.Time
	count int
	busy  bool
}

var tgLimits = struct {
	sync.Mutex
	byUser map[[32]byte]tgWindow
}{byUser: make(map[[32]byte]tgWindow)}

func tgReserve(username string) func(bool) {
	key := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	tgLimits.Lock()
	defer tgLimits.Unlock()
	now := time.Now()
	for k, w := range tgLimits.byUser {
		if !w.busy && !now.Before(w.until) {
			delete(tgLimits.byUser, k)
		}
	}
	w := tgLimits.byUser[key]
	if w.busy || w.count >= 3 {
		return nil
	}
	if w.count == 0 {
		w.until = now.Add(10 * time.Minute)
	}
	w.count++
	w.busy = true
	tgLimits.byUser[key] = w
	return func(ok bool) {
		tgLimits.Lock()
		defer tgLimits.Unlock()
		w.busy = false
		if !ok {
			w.count = 3
			w.until = time.Now().Add(10 * time.Minute)
		}
		tgLimits.byUser[key] = w
	}
}

func tgDynamic(ctx context.Context, c *http.Client, base Instance, skip map[string]bool) (Instance, string, error) {
	a, ok := tgConsent(base)
	if !ok || c == nil {
		return Instance{}, "", errTGRegistration
	}
	hosts, err := ListTorGuardRelays(ctx, c, "wireguard")
	if err != nil {
		return Instance{}, "", err
	}
	hosts = slices.DeleteFunc(hosts, func(h string) bool { return h == a.Source || skip[h] })
	if len(hosts) == 0 || ctx.Err() != nil {
		return Instance{}, "", errTGRegistration
	}
	host := hosts[rand.IntN(len(hosts))]
	creds, _ := providerCredentials(a.Credentials)
	done := tgReserve(creds.Username)
	if done == nil {
		return Instance{}, "", errTGRegistration
	}
	profile, err := tgWireGuard(ctx, c, host, a.Credentials)
	if err == nil {
		_, _, err = providerWireGuard(profile)
	}
	done(err == nil)
	if err != nil {
		return Instance{}, "", errTGRegistration
	}
	base.Options = maps.Clone(base.Options)
	base.Options["profile"] = profile
	delete(base.Options, "extra")
	delete(base.Options, "country")
	delete(base.Options, "city")
	return base, host, nil
}

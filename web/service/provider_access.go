package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
)

// Account numbers are request-only. Retaining a feed URL requires explicit opt-in.
type ProviderAccess struct {
	Relay, Secret, Source                    string
	AllowTGRegistration, RefreshSubscription bool
}

func init() { coremgr.ResolveProviderPeer = publicDestination }

func providerClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: publicRoundTripper{&http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 6 * time.Second, MaxResponseHeaderBytes: 65536}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

var providerProvisioning = make(chan struct{}, 1)

func (cmd CoreCommand) provision(ctx context.Context, m *coremgr.Manager, client *http.Client) (string, error) {
	i := cmd.Instance
	provider, method := coremgr.ProviderOf(i)
	bad := errors.New("confirm a compatible VPN provider and method")
	if !cmd.Confirm || (i.Kind != coremgr.VPN && !(cmd.Action == "providerRelays" && i.Kind == "firefox")) || i.Options["profile"] != "" {
		return "", bad
	}
	if cmd.Action == "providerRelays" {
		if (provider == "torguard" || provider == "custom") && method == "v2ray" && cmd.Access != nil && len(cmd.Access.Secret) <= 8192 && coremgr.ProviderFeed != nil {
			servers, _, err := coremgr.ProviderFeed(cmd.Access.Secret, "")
			if err != nil {
				return "", err
			}
			data, e := json.Marshal(servers)
			return string(data), e
		}
		if cmd.Access != nil || i.Options["extra"] != "" {
			return "", bad
		}
		var rows any
		var err error
		switch provider {
		case "mullvad":
			rows, err = coremgr.ListMullvadRelays(ctx, client)
		case "torguard":
			if cmd.Format == "locations" {
				rows, err = coremgr.ListTorGuardLocations(ctx, client, method)
			} else {
				rows, err = coremgr.ListTorGuardRelays(ctx, client, method)
			}
		case "express":
			if method != "wireguard" && method != "openvpn" {
				return "", bad
			}
			rows, err = coremgr.ListExpressRelays(ctx, client)
		case "firefox":
			rows, err = coremgr.ListFirefoxCountries(ctx, client)
		case "proton":
			if method != "openvpn" {
				return "", bad
			}
			if cmd.Format == "locations" {
				rows, err = coremgr.ListProtonLocations(ctx, client)
			} else {
				rows, err = coremgr.ListProtonRelays(ctx, client)
			}
		case "nord":
			if cmd.Format == "locations" {
				rows, err = coremgr.ListNordLocations(ctx, client, method)
			} else if method == "wireguard" {
				rows, err = coremgr.ListNordWireGuardRelays(ctx, client)
			} else {
				rows, err = coremgr.ListNordRelays(ctx, client)
			}
		case "windscribe":
			if cmd.Format == "locations" {
				rows, err = coremgr.ListWindscribeLocations(ctx, client, nil)
			} else {
				rows, err = coremgr.ListWindscribeRelays(ctx, client)
			}
		case "surfshark":
			rows, err = coremgr.ListSurfsharkRelays(ctx, client)
		case "vpngate":
			rows, err = coremgr.ListVPNGateCountries(ctx, client)
		default:
			return "", bad
		}
		if err != nil {
			return "", err
		}
		data, e := json.Marshal(rows)
		return string(data), e
	}
	if cmd.Action != "providerCreate" || cmd.Access == nil || len(cmd.Access.Secret) > 8192 || len(cmd.Access.Relay) > 256 {
		return "", bad
	}
	select {
	case providerProvisioning <- struct{}{}:
		defer func() { <-providerProvisioning }()
	default:
		return "", errors.New("another provider setup is running")
	}
	if err := m.CheckProviderCreate(i); err != nil {
		return "", err
	}
	a := cmd.Access
	if method == "v2ray" && i.Options["extra"] != "" {
		return "", bad
	}
	if a.RefreshSubscription && (method != "v2ray" || a.Source != "" || a.Secret == "") {
		return "", bad
	}
	if a.AllowTGRegistration && (provider != "torguard" || method != "wireguard" || a.Source != "" || a.Secret != "" || a.RefreshSubscription) {
		return "", bad
	}
	if a.Source != "" {
		if method != "openvpn" || a.Secret != "" || len(a.Source) > 96 {
			return "", bad
		}
		provision := map[string]func(context.Context, *http.Client, coremgr.Instance, string) (coremgr.Instance, error){
			"nord": coremgr.ProvisionNord, "surfshark": coremgr.ProvisionSurfshark, "torguard": coremgr.ProvisionTorGuard, "proton": coremgr.ProvisionProton, "windscribe": coremgr.ProvisionWindscribe,
		}[provider]
		if provision == nil {
			return "", bad
		}
		return "", m.CreateLinked(i, a.Source, func(x coremgr.Instance) (coremgr.Instance, error) {
			return provision(ctx, client, x, a.Relay)
		})
	}
	var rollback func() error
	var err error
	switch {
	case provider == "mullvad":
		i, rollback, err = coremgr.ProvisionMullvad(ctx, client, i, a.Secret, a.Relay)
	case provider == "torguard" && (method == "openvpn" || method == "wireguard") && a.Secret == "":
		if a.AllowTGRegistration {
			i, err = coremgr.ProvisionTorGuardDynamic(ctx, client, i, a.Relay)
		} else {
			i, err = coremgr.ProvisionTorGuard(ctx, client, i, a.Relay)
		}
	case provider == "windscribe" && method == "openvpn" && a.Secret == "":
		i, err = coremgr.ProvisionWindscribe(ctx, client, i, a.Relay)
	case provider == "proton" && method == "openvpn" && a.Secret == "":
		i, err = coremgr.ProvisionProton(ctx, client, i, a.Relay)
	case provider == "nord" && method == "openvpn" && a.Secret == "":
		i, err = coremgr.ProvisionNord(ctx, client, i, a.Relay)
	case provider == "vpngate" && a.Secret == "":
		i, err = coremgr.ProvisionVPNGate(ctx, client, i, a.Relay)
	case provider == "surfshark" && method == "openvpn" && a.Secret == "":
		i, err = coremgr.ProvisionSurfshark(ctx, client, i, a.Relay)
	case (provider == "torguard" || provider == "custom") && method == "v2ray" && coremgr.ProviderFeed != nil:
		_, i.Options["profile"], err = coremgr.ProviderFeed(a.Secret, a.Relay)
		if a.RefreshSubscription {
			i.Options["extra"] = a.Secret
			if err == nil && a.Relay == "" {
				// The locally managed source needs just one endpoint, even for large feeds.
				i.Options["profile"], _, _ = strings.Cut(i.Options["profile"], "\n")
			}
		}
	default:
		return "", bad
	}
	if err != nil {
		return "", err
	}
	if err = ctx.Err(); err == nil {
		_, err = m.ConfirmedAction("create", i, true)
	}
	if err != nil && provider == "torguard" && method == "wireguard" {
		return "", errors.New("profile save failed after TorGuard registration, check the device before retrying")
	}
	if err != nil && rollback != nil && rollback() != nil {
		return "", errors.New("save failed and device cleanup was not confirmed, check Mullvad devices before retrying")
	}
	return "", err
}

func (cmd CoreCommand) ProviderSignIn(ctx context.Context, owner [32]byte) (string, error) {
	m, err := Cores()
	if err != nil {
		return "", err
	}
	bad := errors.New("invalid provider sign-in command")
	if cmd.Login == nil || !cmd.Confirm {
		return "", bad
	}
	a := *cmd.Login
	if cmd.Action == "planLocations" {
		if owner == ([32]byte{}) || cmd.Access != nil || a != (coremgr.ProviderLogin{}) {
			return "", bad
		}
		return m.PlanLocations(cmd.Instance)
	}
	if cmd.Action == "planSync" || cmd.Action == "planSchedule" || cmd.Action == "planLogout" {
		if a != (coremgr.ProviderLogin{SyncHours: a.SyncHours}) || cmd.Access != nil || cmd.Action != "planSchedule" && a.SyncHours != 0 || owner == ([32]byte{}) {
			return "", bad
		}
		return "", m.PlanAction(ctx, cmd.Action, cmd.Instance, a.SyncHours, planNotice)
	}
	if a.KeepSession || a.SyncHours != 0 {
		p, method := coremgr.ProviderOf(cmd.Instance)
		if !a.KeepSession || !coremgr.ValidSyncHours(a.SyncHours) || a.ID != "" || a.Cancel || cmd.Action != p+"Login" || !(p == "proton" && (method == "wireguard" || method == "wg-tcp") || p == "windscribe" && method == "wireguard") {
			return "", bad
		}
	}
	for k := range cmd.Instance.Options {
		if strings.HasPrefix(k, "plan") {
			return "", bad
		}
	}
	if cmd.Instance.Kind == "firefox" {
		if cmd.Action != "firefoxLogin" && cmd.Action != "providerCreate" || cmd.Access != nil {
			return "", bad
		}
		return m.FirefoxSignIn(ctx, owner, *cmd.Login, cmd.Instance, cmd.Action == "providerCreate")
	}
	relay := ""
	if cmd.Action == "providerRefresh" {
		p, method := coremgr.ProviderOf(cmd.Instance)
		if cmd.Instance.Kind != coremgr.VPN || !(p == "proton" && (method == "wireguard" || method == "wg-tcp") || p == "windscribe" && method == "wireguard") {
			return "", bad
		}
	}
	if cmd.Access != nil {
		if (cmd.Action != "providerCreate" && cmd.Action != "providerRefresh") || cmd.Access.RefreshSubscription || cmd.Access.AllowTGRegistration || cmd.Access.Secret != "" || cmd.Access.Source != "" || len(cmd.Access.Relay) > 256 {
			return "", bad
		}
		relay = cmd.Access.Relay
	}
	if cmd.Instance.Options["provider"] == "windscribe" {
		if cmd.Action == "providerRelays" && cmd.Format == "locations" {
			relay = "locations"
		}
		return m.WindscribeSignIn(ctx, owner, *cmd.Login, cmd.Instance, cmd.Action, relay, providerClient())
	}
	if cmd.Action == "providerRelays" && cmd.Format == "locations" {
		relay = "locations"
	}
	return m.BrowserSignIn(ctx, owner, *cmd.Login, cmd.Instance, cmd.Action, relay, providerClient())
}

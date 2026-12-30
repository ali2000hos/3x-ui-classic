package coremgr

import (
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

const protonPlanURL = protonLoginAPI + "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true"
const protonCertURL = protonLoginAPI + "/vpn/v1/certificate"

var errProtonCert = errors.New("Proton WireGuard certificate not confirmed; review your VPN keys before retrying")

// Follow ProtonVPN/python-proton-vpn-api-core's v1 server list and the Android
// app's per-protocol overrides. Do not mix in public fallback servers.
func fetchProtonPlan(ctx context.Context, c *http.Client, auth, method string, tier int) (string, error) {
	var response struct {
		Code           int
		LogicalServers []struct {
			Status, Features                int
			Tier                            *int
			ExitCountry, City, VPNGatewayID string
			Servers                         []struct {
				Status, ServicesDown             int
				Domain, EntryIP, X25519PublicKey string
				EntryPerProtocol                 map[string]struct {
					IPv4  string
					Ports []uint16
				}
			}
		}
	}
	code, e := loginJSON(ctx, c, http.MethodGet, protonPlanURL, auth, nil, &response)
	if code == http.StatusUnauthorized {
		return "", errProtonAccess
	}
	if e != nil || code != 200 || response.Code != 1000 {
		return "", errWGPlan
	}
	protocol, port := "WireGuardUDP", uint16(51820)
	if method == "wg-tcp" {
		protocol, port = "WireGuardTCP", 443
	}
	seen := map[string]bool{}
	var list []wgPlanPeer
	for _, l := range response.LogicalServers {
		// Exclude organization-only, Tor and Secure Core routes that require extra policy.
		if l.Status != 1 || l.Tier == nil || *l.Tier < 0 || *l.Tier > tier || l.VPNGatewayID != "" || l.Features&3 != 0 {
			continue
		}
		for _, r := range l.Servers {
			if r.Status != 1 || r.ServicesDown != 0 || !dnsName(r.Domain) || !strings.HasSuffix(r.Domain, ".protonvpn.net") {
				continue
			}
			p := wgPlanPeer{RelayLocation{r.EntryIP, l.ExitCountry, l.City}, port, r.X25519PublicKey}
			if entry, ok := r.EntryPerProtocol[protocol]; ok {
				if entry.IPv4 != "" {
					p.Host = entry.IPv4
				}
				if len(entry.Ports) > 0 {
					p.Port = entry.Ports[0]
				}
			}
			if !p.valid() || seen[p.Host] {
				continue
			}
			seen[p.Host] = true
			list = append(list, p)
		}
	}
	raw, err := json.Marshal(list)
	if err != nil || len(list) == 0 || len(raw) > 4<<20 {
		return "", errWGPlan
	}
	return string(raw), nil
}

// ProtonMail/WebClients WireGuardConfigurationSection submits an Ed25519
// public key for a persistent device and uses its X25519 form for WireGuard.
func registerProtonDevice(ctx context.Context, f *providerFlow) (string, func() bool, error) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", nil, errProtonCert
	}
	request := map[string]string{"Mode": "persistent", "ClientPublicKey": base64.StdEncoding.EncodeToString(pub), "DeviceName": "VPN-" + f.id[:min(10, len(f.id))]}
	var cert struct {
		Code                          int
		SerialNumber, ClientKey, Mode string
		ExpirationTime                int64
	}
	code, e := loginJSON(ctx, f.client, http.MethodPost, protonCertURL, f.profile, request, &cert)
	if e != nil || code != 200 || cert.Code != 1000 || cert.Mode != "persistent" || cert.SerialNumber == "" || cert.ExpirationTime <= time.Now().Unix() {
		return "", nil, errProtonCert
	}
	if cert.ClientKey != request["ClientPublicKey"] {
		block, _ := pem.Decode([]byte(cert.ClientKey))
		if block == nil {
			return "", nil, errProtonCert
		}
		actual, e := x509.ParsePKIXPublicKey(block.Bytes)
		if e != nil || !pub.Equal(actual) {
			return "", nil, errProtonCert
		}
	}
	rollback := func() bool {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var reply struct{ Code int }
		status, e := loginJSON(cleanup, f.client, http.MethodDelete, protonCertURL, f.profile, map[string]string{"SerialNumber": cert.SerialNumber}, &reply)
		return status == 204 || e == nil && status == 200 && reply.Code == 1000
	}
	scalar := sha512.Sum512(key.Seed())
	scalar[0] &= 248
	scalar[31] &= 127
	scalar[31] |= 64
	return base64.StdEncoding.EncodeToString(scalar[:32]), rollback, nil
}

func (m *Manager) saveProtonPlan(ctx context.Context, action string, i Instance, f *providerFlow, relay string) (string, error) {
	list, e := wgPlanPeers(f.plan)
	if e != nil {
		return "", e
	}
	i.Options = maps.Clone(i.Options)
	i.Options["plan"] = f.plan
	if action == "providerRefresh" {
		profile, err := m.existingPlanProfile(i, f.planOwner)
		if err != nil {
			return "", err
		}
		if profile == "" {
			return "", errWGPlan
		}
		i.Options["profile"] = profile
		return m.saveSessionPlan(action, i, f, len(list))
	}
	p := list[rand.IntN(len(list))]
	if relay != "" {
		for _, row := range list {
			if row.Host == relay {
				p = row
				break
			}
		}
		if p.Host != relay {
			return "", errWGPlan
		}
	}
	private, rollback, e := registerProtonDevice(ctx, f)
	if e != nil {
		return "", e
	}
	target, extra := p.endpoint(i.Options["method"])
	i.Options["country"], i.Options["city"] = p.Country, p.City
	i.Options["extra"] = extra
	i.Options["profile"] = fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s\nPersistentKeepalive = 25\n", private, p.Key, target)
	var result string
	if e = ctx.Err(); e == nil {
		result, e = m.saveSessionPlan(action, i, f, len(list))
	}
	if e != nil && !rollback() {
		return "", errProtonCert
	}
	return result, e
}

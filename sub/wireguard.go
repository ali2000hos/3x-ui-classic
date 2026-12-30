package sub

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
	"golang.org/x/crypto/curve25519"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

// wireguardServer is what a client needs to know about a WireGuard inbound.
type wireguardServer struct {
	publicKey string
	mtu       int
	finalmask map[string]any
	reserved  []int
}

func readWireguardServer(inbound *model.Inbound) (server wireguardServer, ok bool) {
	var settings struct {
		SecretKey string
		MTU       int
	}
	_ = json.Unmarshal([]byte(inbound.Settings), &settings)
	key, err := conf.ParseWireGuardKey(settings.SecretKey)
	if err != nil {
		return server, false
	}
	raw, err := hex.DecodeString(key)
	if err != nil {
		return server, false
	}
	public, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return server, false
	}
	server.publicKey = base64.StdEncoding.EncodeToString(public)
	server.mtu = settings.MTU
	server.finalmask, _ = unmarshalStreamSettings(inbound.StreamSettings)["finalmask"].(map[string]any)
	return server, true
}

type wireguardEndpoint struct {
	host   string
	port   int
	remark string
}

// wireguardEndpoints are the external proxies of the inbound, or else its own address.
func wireguardEndpoints(inbound *model.Inbound, host string) (endpoints []wireguardEndpoint) {
	external, _ := unmarshalStreamSettings(inbound.StreamSettings)["externalProxy"].([]any)
	for _, entry := range external {
		ep, _ := entry.(map[string]any)
		dest, _ := ep["dest"].(string)
		port, _ := ep["port"].(float64)
		remark, _ := ep["remark"].(string)
		if dest != "" && port > 0 {
			endpoints = append(endpoints, wireguardEndpoint{dest, int(port), remark})
		}
	}
	if len(endpoints) == 0 {
		endpoints = []wireguardEndpoint{{host: host, port: inbound.Port}}
	}
	return endpoints
}

func (s *SubService) genWireguardLink(inbound *model.Inbound, email string) string {
	server, ok := readWireguardServer(inbound)
	clients, _ := subscriptionClients(inbound)
	index := findClientIndex(clients, email)
	if !ok || index < 0 || clients[index].PrivateKey == "" { // a client may keep its private key to itself
		return ""
	}
	client := clients[index]
	params := map[string]string{"publickey": server.publicKey, "address": strings.Join(client.AllowedIPs, ",")}
	if server.mtu > 0 {
		params["mtu"] = strconv.Itoa(server.mtu)
	}
	if client.PreSharedKey != "" {
		params["presharedkey"] = client.PreSharedKey
	}
	if client.KeepAlive > 0 {
		params["keepalive"] = strconv.Itoa(client.KeepAlive)
	}
	if server.finalmask != nil {
		applyFinalMaskParams(server.finalmask, params)
	}
	var links []string
	for _, ep := range wireguardEndpoints(inbound, s.resolveInboundAddress(inbound)) {
		link := fmt.Sprintf("wireguard://%s@%s", url.QueryEscape(client.PrivateKey), net.JoinHostPort(strings.Trim(ep.host, "[]"), strconv.Itoa(ep.port)))
		links = append(links, buildLinkWithParams(link, params, s.genRemark(inbound, email, ep.remark)))
	}
	return strings.Join(links, "\n")
}

// wireguardConfigs are the JSON subscription entries of one WireGuard client.
func (s *SubJsonService) wireguardConfigs(inbound *model.Inbound, client model.Client, host string) (configs []json_util.RawMessage) {
	server, ok := readWireguardServer(inbound)
	if !ok || client.PrivateKey == "" {
		return nil
	}
	for _, ep := range wireguardEndpoints(inbound, host) {
		proxy, _ := json.MarshalIndent(s.wireguardOutbound(client, server, ep), "", "  ")
		config := maps.Clone(s.configJson)
		config["outbounds"] = append([]json_util.RawMessage{proxy}, s.defaultOutbounds...)
		config["remarks"] = s.SubService.genRemark(inbound, client.Email, ep.remark)
		out, _ := json.MarshalIndent(config, "", "  ")
		configs = append(configs, out)
	}
	return configs
}

func (s *SubJsonService) wireguardOutbound(client model.Client, server wireguardServer, ep wireguardEndpoint) map[string]any {
	peer := map[string]any{
		"publicKey":  server.publicKey,
		"endpoint":   net.JoinHostPort(strings.Trim(ep.host, "[]"), strconv.Itoa(ep.port)),
		"allowedIPs": []string{"0.0.0.0/0", "::/0"},
	}
	if client.PreSharedKey != "" {
		peer["preSharedKey"] = client.PreSharedKey
	}
	if client.KeepAlive > 0 {
		peer["keepAlive"] = client.KeepAlive
	}
	settings := map[string]any{"secretKey": client.PrivateKey, "address": client.AllowedIPs, "peers": []any{peer}}
	if server.mtu > 0 {
		settings["mtu"] = server.mtu
	}
	outbound := map[string]any{"tag": "proxy", "protocol": "wireguard", "settings": settings}
	finalmask := server.finalmask
	if s.finalMask != nil {
		finalmask = mergeFinalMask(finalmask, s.finalMask)
	}
	if len(finalmask) > 0 {
		outbound["streamSettings"] = map[string]any{"finalmask": finalmask}
	}
	if len(server.reserved) > 0 {
		settings["reserved"] = server.reserved
	}
	return outbound
}

// wireguardProxies are the Clash (mihomo) entries of one WireGuard client.
func (s *SubClashService) wireguardProxies(inbound *model.Inbound, client model.Client, host string) (proxies []map[string]any) {
	server, ok := readWireguardServer(inbound)
	// mihomo has no FinalMask: a masked inbound would never answer
	if !ok || client.PrivateKey == "" || server.finalmask != nil {
		return nil
	}
	return s.wireguardPeerProxies(inbound, client, host, server)
}

func (s *SubClashService) wireguardPeerProxies(inbound *model.Inbound, client model.Client, host string, server wireguardServer) (proxies []map[string]any) {
	for _, ep := range wireguardEndpoints(inbound, host) {
		proxy := map[string]any{
			"name":        s.SubService.genRemark(inbound, client.Email, ep.remark),
			"type":        "wireguard",
			"server":      ep.host,
			"port":        ep.port,
			"udp":         true,
			"private-key": client.PrivateKey,
			"public-key":  server.publicKey,
			"allowed-ips": []string{"0.0.0.0/0", "::/0"},
		}
		for _, value := range client.AllowedIPs {
			if prefix, err := netip.ParsePrefix(value); err == nil {
				if prefix.Addr().Is4() {
					proxy["ip"] = prefix.Addr().String()
				} else {
					proxy["ipv6"] = prefix.Addr().String()
				}
			}
		}
		if client.PreSharedKey != "" {
			proxy["pre-shared-key"] = client.PreSharedKey
		}
		if client.KeepAlive > 0 {
			proxy["persistent-keepalive"] = client.KeepAlive
		}
		if server.mtu > 0 {
			proxy["mtu"] = server.mtu
		}
		if len(server.reserved) > 0 {
			proxy["reserved"] = server.reserved
		}
		proxies = append(proxies, proxy)
	}
	return proxies
}

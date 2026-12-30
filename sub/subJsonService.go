package sub

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

//go:embed default.json
var defaultJson string

// SubJsonService handles JSON subscription configuration generation and management.
type SubJsonService struct {
	configJson       map[string]any
	defaultOutbounds []json_util.RawMessage
	fragmentOrNoises bool
	mux              string
	finalMask        map[string]any // added to every proxy, nil is off
	profiles         []subProfile
	balancer         *jsonBalancer // nil is off

	SubService *SubService
}

// NewSubJsonService creates a new JSON subscription service with the given configuration.
func NewSubJsonService(fragment string, noises string, mux string, rules string, subService *SubService) *SubJsonService {
	var configJson map[string]any
	var defaultOutbounds []json_util.RawMessage
	json.Unmarshal([]byte(defaultJson), &configJson)
	if outboundSlices, ok := configJson["outbounds"].([]any); ok {
		for _, defaultOutbound := range outboundSlices {
			jsonBytes, _ := json.Marshal(defaultOutbound)
			defaultOutbounds = append(defaultOutbounds, jsonBytes)
		}
	}

	fragmentOrNoises := false
	if fragment != "" || noises != "" {
		fragmentOrNoises = true
		defaultOutboundsSettings := map[string]any{
			"domainStrategy": "UseIP",
			"redirect":       "",
		}

		if fragment != "" {
			defaultOutboundsSettings["fragment"] = json_util.RawMessage(fragment)
		}

		if noises != "" {
			defaultOutboundsSettings["noises"] = json_util.RawMessage(noises)
		}

		defaultDirectOutbound := map[string]any{
			"protocol": "freedom",
			"settings": defaultOutboundsSettings,
			"tag":      "direct_out",
		}
		jsonBytes, _ := json.MarshalIndent(defaultDirectOutbound, "", "  ")
		defaultOutbounds = append(defaultOutbounds, jsonBytes)
	}

	if rules != "" {
		var newRules []any
		routing, _ := configJson["routing"].(map[string]any)
		defaultRules, _ := routing["rules"].([]any)
		json.Unmarshal([]byte(rules), &newRules)
		defaultRules = append(newRules, defaultRules...)
		routing["rules"] = defaultRules
		configJson["routing"] = routing
	}

	return &SubJsonService{
		configJson:       configJson,
		defaultOutbounds: defaultOutbounds,
		fragmentOrNoises: fragmentOrNoises,
		mux:              mux,
		SubService:       subService,
	}
}

// setOptions applies the opt-in JSON features; empty or invalid values change nothing.
func (s *SubJsonService) setOptions(options SubOptions) {
	s.finalMask = jsonObject(options.JsonFinalMask)
	s.profiles = parseProfiles(options.JsonProfiles)
	s.balancer = parseJsonBalancer(options.JsonBalancer)
	if options.JsonLocalOnly { // the local proxy has no password
		inbounds, _ := s.configJson["inbounds"].([]any)
		for _, inbound := range inbounds {
			if object, ok := inbound.(map[string]any); ok {
				object["listen"] = "127.0.0.1"
			}
		}
	}
	if dns := jsonObject(options.JsonDns); dns != nil {
		s.configJson["dns"] = dns
	}
}

func jsonObject(text string) map[string]any {
	var object map[string]any
	if json.Unmarshal([]byte(text), &object) != nil || len(object) == 0 {
		return nil
	}
	return object
}

// GetJson generates a JSON subscription configuration for the given subscription ID and host.
func (s *SubJsonService) GetJson(subId string, host string) (string, string, error) {
	inbounds, err := s.SubService.getInboundsBySubId(subId)
	if err != nil {
		return "", "", err
	}
	return s.jsonForInbounds(subId, host, inbounds, nil, false)
}

func (s *SubJsonService) GetProfileJSON(subID, host string, p *subProfile) (string, string, error) {
	ins, err := s.SubService.exportInbounds(subID, p)
	if err != nil {
		return "", "", err
	}
	local := *s
	local.profiles = nil
	local.balancer = nil
	if p != nil {
		local = *p.apply(&local)
		if p.Template != nil {
			seen := map[int]bool{}
			defaults, _ := local.configJson["inbounds"].([]any)
			for _, raw := range defaults {
				in, _ := raw.(map[string]any)
				port := importPort(in["port"])
				if seen[port] {
					return "", "", fmt.Errorf("conflicting Xray listener ports")
				}
				seen[port] = true
			}
		}
		if p.Strategy != "" {
			local.balancer = &jsonBalancer{Strategy: p.Strategy, Remarks: p.Name, Weights: p.Weights, probe: p.probe()}
		}
		if p.Fragment != nil {
			f := p.Fragment
			mask := map[string]any{"type": "fragment", "settings": map[string]any{"packets": f.Packets, "length": f.Length, "delay": f.Interval}}
			local.finalMask = mergeFinalMask(local.finalMask, map[string]any{"tcp": []any{mask}})
		}
	}
	return local.jsonForInbounds(subID, host, ins, p, true)
}

func (s *SubJsonService) jsonForInbounds(subId, host string, inbounds []*model.Inbound, profile *subProfile, explicit bool) (string, string, error) {
	var err error
	if len(inbounds) == 0 {
		return "", "", nil
	}

	var clientTraffics []xray.ClientTraffic
	var configArray []json_util.RawMessage
	var members []balancerMember
	counts := exportCounts{}
	var exits exitNames

	if profile != nil && profile.Warp != "" {
		config, err := s.warpJSON(inbounds, profile)
		if err != nil {
			return "", "", err
		}
		for _, in := range inbounds {
			clientTraffics = append(clientTraffics, in.ClientStats...)
		}
		return config, trafficHeader(clientTraffics), nil
	}
	// Prepare Inbounds
	for _, inbound := range inbounds {
		if inbound.Protocol == model.TrustTunnel || inbound.Protocol == model.Mieru || inbound.Protocol == model.TUIC || inbound.Protocol == model.MTProto || inbound.Protocol == model.AmneziaWG { // no native Xray client profile
			protocol := string(inbound.Protocol)
			profile.omit(protocol, counts.next(protocol), "protocol unavailable in Xray JSON")
			continue
		}
		clients, err := subscriptionClients(inbound)
		if err != nil {
			logger.Error("SubJsonService - GetClients: Unable to get clients from inbound")
		}
		if clients == nil {
			continue
		}
		if len(inbound.Listen) > 0 && inbound.Listen[0] == '@' {
			listen, port, streamSettings, err := s.SubService.getFallbackMaster(inbound.Listen, inbound.StreamSettings)
			if err == nil {
				inbound.Listen = listen
				inbound.Port = port
				inbound.StreamSettings = streamSettings
			}
		}

		for _, client := range clients {
			if client.SubID == subId && client.Reverse == nil { // a tunnel client is not for users
				clientTraffics = append(clientTraffics, s.SubService.getClientTraffics(inbound.ClientStats, client.Email))
				local := s
				for _, p := range s.profiles {
					if p.Strategy == "" && !p.explicitOnly() && p.matches(inbound.Remark) {
						local = p.apply(s)
						break
					}
				}
				entries := destinations(inbound, client, &exits)
				if profile != nil && profile.Chain != "" && profile.Chain == inbound.Remark {
					entries = entries[:min(1, len(entries))] // a chain has one first hop
				}
				for _, entry := range entries {
					copyIn := *entry.inbound
					newConfigs := local.profileConfig(&copyIn, entry.client, host, profile, counts)
					configArray = append(configArray, newConfigs...)
					for _, config := range newConfigs {
						members = append(members, balancerMember{inbound.Remark, config})
					}
				}
			}
		}
	}

	if len(configArray) == 0 {
		return "", "", nil
	}

	if profile != nil && profile.Chain != "" {
		members, err = s.chainMembers(members, profile.Chain)
		if err != nil {
			return "", "", err
		}
		configArray = nil
		for _, m := range members {
			configArray = append(configArray, m.config)
		}
	}
	configArray = append(s.profileConfigs(members), configArray...)
	if !explicit {
		if remark := s.SubService.infoRemark(subId); remark != "" {
			configArray = append([]json_util.RawMessage{s.infoConfig(remark)}, configArray...)
		}
	}

	body, err := encodeConfigs(configArray)
	return body, trafficHeader(clientTraffics), err
}

func encodeConfigs(configArray []json_util.RawMessage) (string, error) {
	var err error
	// Existing clients expect a single object for one profile, an array for several.
	var finalJson []byte
	if len(configArray) == 1 {
		finalJson, err = json.MarshalIndent(configArray[0], "", "  ")
	} else {
		finalJson, err = json.MarshalIndent(configArray, "", "  ")
	}

	return string(finalJson), err
}

// infoConfig is a placeholder server; apps only show its name.
func (s *SubJsonService) infoConfig(remark string) json_util.RawMessage {
	socks, _ := json.Marshal(map[string]any{
		"tag": "proxy", "protocol": "socks",
		"settings": map[string]any{"address": "127.0.0.1", "port": 1080},
	})
	config := maps.Clone(s.configJson)
	config["remarks"] = remark
	config["outbounds"] = append([]json_util.RawMessage{socks}, s.defaultOutbounds...)
	out, _ := json.MarshalIndent(config, "", "  ")
	return out
}

func (s *SubJsonService) getConfig(inbound *model.Inbound, client model.Client, host string) []json_util.RawMessage {
	return s.profileConfig(inbound, client, host, nil, nil)
}

func (s *SubJsonService) profileConfig(inbound *model.Inbound, client model.Client, host string, p *subProfile, counts exportCounts) []json_util.RawMessage {
	singServer := inbound.Protocol == model.SingBox
	if singServer {
		projected, node := singPublic(inbound, client)
		if node != nil {
			copy := *inbound
			tls := map[string]any{"serverName": node["sni"], "alpn": node["alpn"], "settings": map[string]any{"serverName": node["sni"]}}
			if ech, ok := node["ech-opts"].(map[string]any); ok {
				tls["settings"].(map[string]any)["echConfigList"] = ech["config"]
			}
			stream := map[string]any{"network": "tcp", "security": "none"}
			if node["tls"] == true {
				stream["security"], stream["tlsSettings"] = "tls", tls
			}
			switch node["type"] {
			case "hysteria2":
				if node["obfs"] == "gecko" {
					break
				}
				copy.Protocol = "hysteria"
				copy.Settings = `{"version":2}`
				client.Auth = firstString(node["password"])
				hy := map[string]any{"version": 2}
				if node["obfs"] == "salamander" {
					hy["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": node["obfs-password"]}}}}
				}
				stream["network"], stream["hysteriaSettings"] = "hysteria", hy
				projected = &copy
			case "socks5", "http":
				copy.Protocol = "http"
				if node["type"] == "socks5" {
					copy.Protocol = "socks"
				}
				projected = &copy
			}
			raw, _ := json.Marshal(stream)
			copy.StreamSettings = string(raw)
		}
		if projected == nil {
			p.omit("sing-box", counts.next("sing-box"), "server transport unavailable in Xray JSON")
			return nil
		}
		inbound = projected
	}
	protocol := string(inbound.Protocol)
	if inbound.Protocol == model.WireGuard {
		idx := counts.next(protocol)
		if p != nil && p.ECH == "require" {
			p.omit(protocol, idx, "WireGuard does not support ECH")
			return nil
		}
		cfg := s.wireguardConfigs(inbound, client, host)
		if len(cfg) == 0 {
			p.omit(protocol, idx, "invalid WireGuard peer or endpoint")
		}
		return cfg
	}
	var newJsonArray []json_util.RawMessage
	stream := s.streamData(inbound.StreamSettings)
	if stream == nil {
		p.omit(protocol, counts.next(protocol), "invalid separate XHTTP download endpoint")
		return nil
	}
	if reality, ok := stream["realitySettings"].(map[string]any); ok && reality["spiderX"] == nil {
		reality["spiderX"] = clientSpiderX(client.Email + "/" + client.SubID)
	}

	externalProxies, ok := stream["externalProxy"].([]any)
	if !ok || len(externalProxies) == 0 {
		externalProxies = []any{
			map[string]any{
				"forceTls": "same",
				"dest":     host,
				"port":     float64(inbound.Port),
				"remark":   "",
			},
		}
	}

	delete(stream, "externalProxy")
	ssReality := inbound.Protocol == model.Shadowsocks && isRealityStream(stream)

	for _, ep := range externalProxies {
		idx := counts.next(protocol)
		extPrxy, _ := ep.(map[string]any)
		dest, _ := extPrxy["dest"].(string)
		port, _ := extPrxy["port"].(float64)
		remark, _ := extPrxy["remark"].(string)
		if dest == "" || port < 1 || port > 65535 || float64(int(port)) != port {
			p.omit(protocol, idx, "invalid endpoint host or port")
			continue
		}
		if force, _ := extPrxy["forceTls"].(string); ssReality && (force == "tls" || force == "none") {
			p.omit(protocol, idx, "cannot override Shadowsocks REALITY")
			continue // would downgrade the protection
		}
		inbound.Listen = dest
		inbound.Port = int(port)
		newStream := maps.Clone(stream) // one entry's changes must not reach the next
		if tag, _ := extPrxy["dialerProxy"].(string); tag != "" {
			// an outbound of the client app's own config; it wins over fragment's
			newStream["sockopt"] = map[string]any{"dialerProxy": tag}
		}
		force, _ := extPrxy["forceTls"].(string)
		switch force {
		case "tls":
			if newStream["security"] != "tls" {
				newStream["security"] = "tls"
				newStream["tlsSettings"] = map[string]any{}
			}
		case "none":
			if newStream["security"] != "none" {
				newStream["security"] = "none"
				delete(newStream, "tlsSettings")
			}
		}
		if newStream["security"] == "tls" || inbound.Protocol == "hysteria" || inbound.Protocol == "hysteria2" {
			newStream["tlsSettings"] = endpointTLSSettings(newStream["tlsSettings"], extPrxy)
		}
		newStream = withProxyECH(newStream, extPrxy)
		if p != nil {
			tls, _ := newStream["tlsSettings"].(map[string]any)
			raw, _ := tls["echConfigList"].(string)
			sni, _ := tls["serverName"].(string)
			if reason := p.checkECH(raw, sni); reason != "" {
				p.omit(protocol, idx, reason)
				continue
			}
			if p.ECH == "off" && raw != "" {
				tls = maps.Clone(tls)
				delete(tls, "echConfigList")
				newStream["tlsSettings"] = tls
			}
		}
		streamSettings, _ := json.MarshalIndent(newStream, "", "  ")

		var newOutbounds []json_util.RawMessage

		switch inbound.Protocol {
		case "masque":
			if newStream["security"] != "tls" {
				continue
			}
			newOutbounds = append(newOutbounds, masqueOutbound(inbound, newStream, client))
		case "vmess":
			newOutbounds = append(newOutbounds, s.genVnext(inbound, streamSettings, client))
		case "vless":
			newOutbounds = append(newOutbounds, s.genVless(inbound, streamSettings, client))
		case "socks", "http":
			if singServer {
				settings := map[string]any{"servers": []any{map[string]any{"address": inbound.Listen, "port": inbound.Port, "users": []any{map[string]any{"user": client.Email, "pass": client.Password}}}}}
				raw, _ := json.Marshal(Outbound{Protocol: protocol, Tag: "proxy", Settings: settings, StreamSettings: streamSettings})
				newOutbounds = append(newOutbounds, raw)
			}
		case "trojan", "shadowsocks":
			newOutbounds = append(newOutbounds, s.genServer(inbound, streamSettings, client))
		case "hysteria", "hysteria2":
			newOutbounds = append(newOutbounds, s.genHy(inbound, newStream, client))
		}

		if len(newOutbounds) == 0 {
			p.omit(protocol, idx, "unsupported Xray protocol or transport")
			continue
		}
		newOutbounds[0] = clientShape(newOutbounds[0])
		newOutbounds = append(newOutbounds, s.defaultOutbounds...)
		newConfigJson := make(map[string]any)
		maps.Copy(newConfigJson, s.configJson)

		newConfigJson["outbounds"] = newOutbounds
		newConfigJson["remarks"] = s.SubService.genRemark(inbound, client.Email, remark)

		// shown under the server's name by Happ and ignored by Xray
		if description, _ := extPrxy["serverDescription"].(string); description != "" {
			newConfigJson["meta"] = map[string]any{"serverDescription": description}
		}

		newConfig, _ := json.MarshalIndent(newConfigJson, "", "  ")
		newJsonArray = append(newJsonArray, newConfig)
	}

	return newJsonArray
}

func (s *SubJsonService) streamData(stream string) map[string]any {
	streamSettings := unmarshalStreamSettings(stream)
	if streamSettings == nil {
		return nil
	}
	security, _ := streamSettings["security"].(string)
	// A previous security mode can leave private server settings behind.
	tls, _ := streamSettings["tlsSettings"].(map[string]any)
	reality, _ := streamSettings["realitySettings"].(map[string]any)
	delete(streamSettings, "tlsSettings")
	delete(streamSettings, "realitySettings")
	switch security {
	case "tls":
		streamSettings["tlsSettings"] = s.tlsData(tls)
	case "reality":
		streamSettings["realitySettings"] = s.realityData(reality)
	}
	delete(streamSettings, "sockopt")

	if s.finalMask != nil {
		streamSettings["finalmask"] = mergeFinalMask(streamSettings["finalmask"], s.finalMask)
	}

	if s.fragmentOrNoises {
		streamSettings["sockopt"] = json_util.RawMessage(`{"dialerProxy": "direct_out", "tcpKeepAliveIdle": 100}`)
	}

	// remove proxy protocol
	network, _ := streamSettings["network"].(string)
	switch network {
	case "tcp":
		streamSettings["tcpSettings"] = s.removeAcceptProxy(streamSettings["tcpSettings"])
	case "ws":
		streamSettings["wsSettings"] = s.removeAcceptProxy(streamSettings["wsSettings"])
	case "httpupgrade":
		streamSettings["httpupgradeSettings"] = s.removeAcceptProxy(streamSettings["httpupgradeSettings"])
	}
	return streamSettings
}

func (s *SubJsonService) removeAcceptProxy(setting any) map[string]any {
	netSettings, ok := setting.(map[string]any)
	if ok {
		delete(netSettings, "acceptProxyProtocol")
	}
	return netSettings
}

func (s *SubJsonService) tlsData(tData map[string]any) map[string]any {
	tlsData := make(map[string]any, 1)
	tlsClientSettings, _ := tData["settings"].(map[string]any)

	tlsData["serverName"] = tData["serverName"]
	tlsData["alpn"] = tData["alpn"]
	if fingerprint, ok := tlsClientSettings["fingerprint"].(string); ok {
		tlsData["fingerprint"] = fingerprint
	}
	addClientTLSExtras(tData, tlsData)
	return tlsData
}

func (s *SubJsonService) realityData(rData map[string]any) map[string]any {
	rltyData := make(map[string]any, 1)
	rltyClientSettings, _ := rData["settings"].(map[string]any)

	rltyData["show"] = false
	rltyData["publicKey"] = rltyClientSettings["publicKey"]
	rltyData["fingerprint"] = rltyClientSettings["fingerprint"]
	rltyData["mldsa65Verify"] = rltyClientSettings["mldsa65Verify"]

	// Set random data
	if spx, ok := rltyClientSettings["spiderX"].(string); ok && spx != "" && spx != "/" {
		rltyData["spiderX"] = spx
	}
	shortIds, ok := rData["shortIds"].([]any)
	if ok && len(shortIds) > 0 {
		rltyData["shortId"], _ = shortIds[random.Num(len(shortIds))].(string)
	} else {
		rltyData["shortId"] = ""
	}
	serverNames, ok := rData["serverNames"].([]any)
	if ok && len(serverNames) > 0 {
		rltyData["serverName"], _ = serverNames[random.Num(len(serverNames))].(string)
	} else {
		rltyData["serverName"] = ""
	}

	return rltyData
}

func (s *SubJsonService) genVnext(inbound *model.Inbound, streamSettings json_util.RawMessage, client model.Client) json_util.RawMessage {
	outbound := Outbound{}
	usersData := make([]UserVnext, 1)

	usersData[0].ID = client.ID
	usersData[0].Email = client.Email
	usersData[0].Security = client.Security
	vnextData := make([]VnextSetting, 1)
	vnextData[0] = VnextSetting{
		Address: inbound.Listen,
		Port:    inbound.Port,
		Users:   usersData,
	}

	outbound.Protocol = string(inbound.Protocol)
	outbound.Tag = "proxy"
	if s.mux != "" {
		outbound.Mux = json_util.RawMessage(s.mux)
	}
	outbound.StreamSettings = streamSettings
	outbound.Settings = map[string]any{
		"vnext": vnextData,
	}

	result, _ := json.MarshalIndent(outbound, "", "  ")
	return result
}

func (s *SubJsonService) genVless(inbound *model.Inbound, streamSettings json_util.RawMessage, client model.Client) json_util.RawMessage {
	outbound := Outbound{}
	outbound.Protocol = string(inbound.Protocol)
	outbound.Tag = "proxy"
	if s.mux != "" {
		outbound.Mux = json_util.RawMessage(s.mux)
	}
	outbound.StreamSettings = streamSettings

	// Add encryption for VLESS outbound from inbound settings
	var inboundSettings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &inboundSettings)
	encryption, _ := inboundSettings["encryption"].(string)
	if encryption == "" {
		encryption = "none" // the core refuses an empty value
	}

	user := map[string]any{
		"id":         client.ID,
		"level":      8,
		"encryption": encryption,
	}
	if client.Flow != "" {
		user["flow"] = client.Flow
	}

	vnext := map[string]any{
		"address": inbound.Listen,
		"port":    inbound.Port,
		"users":   []any{user},
	}

	outbound.Settings = map[string]any{
		"vnext": []any{vnext},
	}
	result, _ := json.MarshalIndent(outbound, "", "  ")
	return result
}

func (s *SubJsonService) genServer(inbound *model.Inbound, streamSettings json_util.RawMessage, client model.Client) json_util.RawMessage {
	outbound := Outbound{}

	serverData := make([]ServerSetting, 1)
	serverData[0] = ServerSetting{
		Address:  inbound.Listen,
		Port:     inbound.Port,
		Level:    8,
		Password: client.Password,
	}

	if inbound.Protocol == model.Shadowsocks {
		var inboundSettings map[string]any
		json.Unmarshal([]byte(inbound.Settings), &inboundSettings)
		method, _ := inboundSettings["method"].(string)
		serverData[0].Method = method

		// server password in multi-user 2022 protocols
		if strings.HasPrefix(method, "2022") {
			if serverPassword, ok := inboundSettings["password"].(string); ok {
				serverData[0].Password = fmt.Sprintf("%s:%s", serverPassword, client.Password)
			}
		}
	}

	outbound.Protocol = string(inbound.Protocol)
	outbound.Tag = "proxy"
	if s.mux != "" {
		outbound.Mux = json_util.RawMessage(s.mux)
	}
	outbound.StreamSettings = streamSettings
	outbound.Settings = map[string]any{
		"servers": serverData,
	}

	result, _ := json.MarshalIndent(outbound, "", "  ")
	return result
}

func (s *SubJsonService) genHy(inbound *model.Inbound, newStream map[string]any, client model.Client) json_util.RawMessage {
	outbound := Outbound{}

	outbound.Protocol = string(inbound.Protocol)
	outbound.Tag = "proxy"

	if s.mux != "" {
		outbound.Mux = json_util.RawMessage(s.mux)
	}

	var settings, stream map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	version, _ := settings["version"].(float64)
	outbound.Settings = map[string]any{
		"version": int(version),
		"address": inbound.Listen,
		"port":    inbound.Port,
	}

	json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	hyStream, _ := stream["hysteriaSettings"].(map[string]any)
	outHyStream := map[string]any{
		"version": int(version),
		"auth":    client.Auth,
	}
	if udpIdleTimeout, ok := hyStream["udpIdleTimeout"].(float64); ok {
		outHyStream["udpIdleTimeout"] = int(udpIdleTimeout)
	}
	newStream["hysteriaSettings"] = outHyStream

	if finalmask, ok := hyStream["finalmask"].(map[string]any); ok {
		if s.finalMask != nil { // keep the subscription's masks too
			finalmask = mergeFinalMask(finalmask, s.finalMask)
		}
		newStream["finalmask"] = finalmask
	}

	newStream["network"] = "hysteria"
	newStream["security"] = "tls"

	outbound.StreamSettings, _ = json.MarshalIndent(newStream, "", "  ")

	result, _ := json.MarshalIndent(outbound, "", "  ")
	return result
}

// clientShape writes the proxy outbound the way current cores load it. "mux" is put
// back, because older client cores read it instead of settings.multiplex.
func clientShape(outbound json_util.RawMessage) json_util.RawMessage {
	translated := xraycompat.Outbounds([]byte("[" + string(outbound) + "]"))
	var before map[string]json.RawMessage
	var after []map[string]json.RawMessage
	if json.Unmarshal(outbound, &before) != nil || json.Unmarshal(translated, &after) != nil || len(after) != 1 {
		return outbound
	}
	if mux, ok := before["mux"]; ok {
		var settings struct{ Flow string }
		var fields map[string]any
		// no traffic passes through Vision with TCP mux, on old or new cores
		if json.Unmarshal(after[0]["settings"], &settings) == nil && settings.Flow != "" && json.Unmarshal(mux, &fields) == nil {
			fields["concurrency"] = -1
			if raw, err := json.Marshal(fields); err == nil {
				mux = raw
			}
		}
		after[0]["mux"] = xdriveMux(after[0]["streamSettings"], mux)
	}
	result, err := json.MarshalIndent(after[0], "", "  ")
	if err != nil {
		return outbound
	}
	return result
}

// mergeFinalMask adds the subscription's masks after the inbound's own, which
// keeps them on the outside of the wire format. The inbound's quicParams win.
func mergeFinalMask(base any, extra map[string]any) map[string]any {
	merged := map[string]any{}
	own, _ := base.(map[string]any)
	maps.Copy(merged, own)
	for key, value := range extra {
		switch key {
		case "tcp", "udp":
			masks, _ := merged[key].([]any)
			if more, _ := value.([]any); len(more) > 0 {
				merged[key] = append(slices.Clone(masks), more...)
			}
		case "quicParams":
			if _, exists := merged[key]; !exists {
				merged[key] = value
			}
		default:
			merged[key] = value
		}
	}
	return merged
}

type Outbound struct {
	Protocol       string               `json:"protocol"`
	Tag            string               `json:"tag"`
	StreamSettings json_util.RawMessage `json:"streamSettings"`
	Mux            json_util.RawMessage `json:"mux,omitempty"`
	Settings       map[string]any       `json:"settings,omitempty"`
}

type VnextSetting struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   []UserVnext `json:"users"`
}

type UserVnext struct {
	ID       string `json:"id"`
	Email    string `json:"email,omitempty"`
	Security string `json:"security,omitempty"`
}

type ServerSetting struct {
	Password string `json:"password"`
	Level    int    `json:"level"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Flow     string `json:"flow,omitempty"`
	Method   string `json:"method,omitempty"`
}

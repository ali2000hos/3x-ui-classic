package sub

import (
	"fmt"
	"slices"
	"strings"

	"github.com/goccy/go-json"
	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

type SubClashService struct {
	inboundService service.InboundService
	SubService     *SubService
	rules          string // the admin's rules or YAML, empty is off
}

func NewSubClashService(subService *SubService) *SubClashService {
	return &SubClashService{SubService: subService}
}

// GetClashLegacy is GetClash limited to what Clash apps that predate Mihomo understand.
func (s *SubClashService) GetClashLegacy(subId string, host string) (string, string, error) {
	return s.getClash(subId, host, true)
}

func (s *SubClashService) GetClash(subId string, host string) (string, string, error) {
	return s.getClash(subId, host, false)
}

func (s *SubClashService) getClash(subId string, host string, legacy bool) (string, string, error) {
	inbounds, err := s.SubService.getInboundsBySubId(subId)
	if err != nil || len(inbounds) == 0 {
		return "", "", err
	}

	var traffic xray.ClientTraffic
	var clientTraffics []xray.ClientTraffic
	var proxies []map[string]any

	for _, inbound := range inbounds {
		clients, err := subscriptionClients(inbound)
		if err != nil {
			logger.Error("SubClashService - GetClients: Unable to get clients from inbound")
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
				proxies = append(proxies, s.getProxies(inbound, client, host)...)
			}
		}
	}

	if len(proxies) == 0 {
		return "", "", nil
	}
	if legacy {
		if proxies = legacyClashProxies(proxies); len(proxies) == 0 {
			return "", "", errNoLegacyClashProxies
		}
	}

	for index, clientTraffic := range clientTraffics {
		if index == 0 {
			traffic.Up = clientTraffic.Up
			traffic.Down = clientTraffic.Down
			traffic.Total = clientTraffic.Total
			if clientTraffic.ExpiryTime > 0 {
				traffic.ExpiryTime = clientTraffic.ExpiryTime
			}
		} else {
			traffic.Up += clientTraffic.Up
			traffic.Down += clientTraffic.Down
			if traffic.Total == 0 || clientTraffic.Total == 0 {
				traffic.Total = 0
			} else {
				traffic.Total += clientTraffic.Total
			}
			if clientTraffic.ExpiryTime != traffic.ExpiryTime {
				traffic.ExpiryTime = 0
			}
		}
	}

	info := s.SubService.infoRemark(subId)
	if info != "" {
		proxies = append([]map[string]any{{"name": info, "type": "socks5", "server": "127.0.0.1", "port": 1080}}, proxies...)
	}

	uniqueNames(proxies)
	proxyNames := make([]string, 0, len(proxies)+1)
	for _, proxy := range proxies {
		if name, ok := proxy["name"].(string); ok && name != "" {
			proxyNames = append(proxyNames, name)
		}
	}
	proxyNames = append(proxyNames, "DIRECT")
	// the first entry of a select group is its default, which must be a real server
	if info != "" && len(proxyNames) > 1 {
		proxyNames[0], proxyNames[1] = proxyNames[1], proxyNames[0]
	}

	config := map[string]any{
		"proxies": proxies,
		"proxy-groups": []map[string]any{{
			"name":    "PROXY",
			"type":    "select",
			"proxies": proxyNames,
		}},
		"rules": []any{"MATCH,PROXY"},
	}
	if !legacy { // old apps cannot read Mihomo's rule types and groups
		mergeClashRules(config, s.rules)
	}

	quoteNumberLike(config)
	finalYAML, err := yaml.Marshal(config)
	if err != nil {
		return "", "", err
	}

	header := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", traffic.Up, traffic.Down, traffic.Total, traffic.ExpiryTime/1000)
	return string(finalYAML), header, nil
}

func (s *SubClashService) getProxies(inbound *model.Inbound, client model.Client, host string) []map[string]any {
	if inbound.Protocol == model.AmneziaWG {
		return s.awgProxies(inbound, client, host)
	}
	if inbound.Protocol == model.WireGuard {
		return s.wireguardProxies(inbound, client, host)
	}
	stream := s.streamData(inbound.StreamSettings)
	externalProxies, ok := stream["externalProxy"].([]any)
	if !ok || len(externalProxies) == 0 {
		externalProxies = []any{map[string]any{
			"forceTls": "same",
			"dest":     host,
			"port":     float64(inbound.Port),
			"remark":   "",
		}}
	}
	delete(stream, "externalProxy")

	proxies := make([]map[string]any, 0, len(externalProxies))
	for _, ep := range externalProxies {
		extPrxy := ep.(map[string]any)
		workingInbound := *inbound
		workingInbound.Listen = extPrxy["dest"].(string)
		workingInbound.Port = int(extPrxy["port"].(float64))
		workingStream := cloneMap(stream)

		switch extPrxy["forceTls"].(string) {
		case "tls":
			if workingStream["security"] != "tls" {
				workingStream["security"] = "tls"
				workingStream["tlsSettings"] = map[string]any{}
			}
		case "none":
			if workingStream["security"] != "none" {
				workingStream["security"] = "none"
				delete(workingStream, "tlsSettings")
				delete(workingStream, "realitySettings")
			}
		}

		proxy := s.buildProxy(&workingInbound, client, workingStream, extPrxy["remark"].(string))
		if len(proxy) > 0 {
			applyClashEndpointTLS(proxy, extPrxy)
			proxies = append(proxies, proxy)
		}
	}
	return proxies
}

func (s *SubClashService) buildProxy(inbound *model.Inbound, client model.Client, stream map[string]any, extraRemark string) map[string]any {
	// Hysteria has its own transport + TLS model, applyTransport /
	// applySecurity don't fit. IsHysteria also covers the literal
	// "hysteria2" protocol string (#4081).
	if model.IsHysteria(inbound.Protocol) {
		return s.buildHysteriaProxy(inbound, client, extraRemark)
	}

	proxy := map[string]any{
		"name":   s.SubService.genRemark(inbound, client.Email, extraRemark),
		"server": inbound.Listen,
		"port":   inbound.Port,
		"udp":    true,
	}

	if inbound.Protocol == model.Shadowsocks && isRealityStream(stream) {
		return nil // mihomo has no REALITY for Shadowsocks
	}

	network, _ := stream["network"].(string)
	if network == "xhttp" && inbound.Protocol != model.VLESS { // mihomo has XHTTP for VLESS only
		return nil
	}
	switch inbound.Protocol {
	case model.VMESS:
		proxy["type"] = "vmess"
		proxy["uuid"] = client.ID
		proxy["alterId"] = 0
		cipher := client.Security
		if cipher == "" {
			cipher = "auto"
		}
		proxy["cipher"] = cipher
	case model.VLESS:
		proxy["type"] = "vless"
		proxy["uuid"] = client.ID
		var inboundSettings map[string]any
		json.Unmarshal([]byte(inbound.Settings), &inboundSettings)
		security, _ := stream["security"].(string)
		if client.Flow != "" && service.VLESSFlowAllowed(network, security, inboundSettings) {
			proxy["flow"] = client.Flow
		}
		if encryption, _ := inboundSettings["encryption"].(string); encryption != "" && encryption != "none" {
			proxy["encryption"] = encryption
		}
	case model.Trojan:
		proxy["type"] = "trojan"
		proxy["password"] = client.Password
	case model.Shadowsocks:
		proxy["type"] = "ss"
		proxy["password"] = client.Password
		var inboundSettings map[string]any
		json.Unmarshal([]byte(inbound.Settings), &inboundSettings)
		method, _ := inboundSettings["method"].(string)
		if method == "" {
			return nil
		}
		proxy["cipher"] = method
		if strings.HasPrefix(method, "2022") {
			if serverPassword, ok := inboundSettings["password"].(string); ok && serverPassword != "" {
				proxy["password"] = fmt.Sprintf("%s:%s", serverPassword, client.Password)
			}
		}
	default:
		return nil
	}

	// Shadowsocks over xray's HTTP header is what mihomo calls the obfs plugin. It
	// only ever asks for "/", so the header must accept that path.
	transport := stream
	if inbound.Protocol == model.Shadowsocks && (network == "" || network == "tcp") {
		if plugin, ok := obfsPlugin(stream); ok {
			proxy["plugin"], proxy["plugin-opts"] = "obfs", plugin
			transport = map[string]any{}
		}
	}
	if !s.applyTransport(proxy, network, transport) {
		return nil
	}

	security, _ := stream["security"].(string)
	if !s.applySecurity(proxy, security, stream) {
		return nil
	}

	return proxy
}

// buildHysteriaProxy produces a mihomo-compatible Clash entry for a
// Hysteria (v1) or Hysteria2 inbound. It reads `inbound.StreamSettings`
// directly instead of going through streamData/tlsData, because those
// helpers prune fields (like `allowInsecure` / the salamander obfs
// block) that the hysteria proxy wants preserved.
func (s *SubClashService) buildHysteriaProxy(inbound *model.Inbound, client model.Client, extraRemark string) map[string]any {
	var inboundSettings map[string]any
	_ = json.Unmarshal([]byte(inbound.Settings), &inboundSettings)

	proxyType := "hysteria2"
	authKey := "password"
	if v, ok := inboundSettings["version"].(float64); ok && int(v) == 1 {
		proxyType = "hysteria"
		authKey = "auth-str"
	}

	proxy := map[string]any{
		"name":   s.SubService.genRemark(inbound, client.Email, extraRemark),
		"type":   proxyType,
		"server": inbound.Listen,
		"port":   inbound.Port,
		"udp":    true,
		authKey:  client.Auth,
	}

	var rawStream map[string]any
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &rawStream)

	// TLS details — hysteria always uses TLS.
	if tlsSettings, ok := rawStream["tlsSettings"].(map[string]any); ok {
		if serverName, ok := tlsSettings["serverName"].(string); ok && serverName != "" {
			proxy["sni"] = serverName
		}
		if alpnList, ok := tlsSettings["alpn"].([]any); ok && len(alpnList) > 0 {
			out := make([]string, 0, len(alpnList))
			for _, a := range alpnList {
				if s, ok := a.(string); ok && s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				proxy["alpn"] = out
			}
		}
		if inner, ok := tlsSettings["settings"].(map[string]any); ok {
			if insecure, ok := inner["allowInsecure"].(bool); ok && insecure {
				proxy["skip-cert-verify"] = true
			}
			if fp, ok := inner["fingerprint"].(string); ok && fp != "" {
				proxy["client-fingerprint"] = fp
			}
			clientChecks := map[string]any{}
			clientCertChecks(inner, clientChecks)
			applyClashCertChecks(proxy, clientChecks)
		}
	}

	// Salamander obfs (Hysteria2). Read the same finalmask.udp[salamander]
	// block the subscription link generator uses.
	if finalmask, ok := rawStream["finalmask"].(map[string]any); ok {
		if udpMasks, ok := finalmask["udp"].([]any); ok {
			for _, m := range udpMasks {
				mask, _ := m.(map[string]any)
				if mask == nil || mask["type"] != "salamander" {
					continue
				}
				settings, _ := mask["settings"].(map[string]any)
				if pw, ok := settings["password"].(string); ok && pw != "" {
					proxy["obfs"] = "salamander"
					proxy["obfs-password"] = pw
					if lo, hi, ok := geckoSizes(settings); ok {
						proxy["obfs"] = "gecko"
						proxy["obfs-min-packet-size"], proxy["obfs-max-packet-size"] = lo, hi
					}
					break
				}
			}
		}
	}

	return proxy
}

func (s *SubClashService) applyTransport(proxy map[string]any, network string, stream map[string]any) bool {
	switch network {
	case "", "tcp":
		proxy["network"] = "tcp"
		tcp, _ := stream["tcpSettings"].(map[string]any)
		if tcp != nil {
			header, _ := tcp["header"].(map[string]any)
			if header != nil {
				typeStr, _ := header["type"].(string)
				if typeStr != "" && typeStr != "none" {
					return false
				}
			}
		}
		return true
	case "ws":
		proxy["network"] = "ws"
		ws, _ := stream["wsSettings"].(map[string]any)
		wsOpts := map[string]any{}
		if ws != nil {
			if path, ok := ws["path"].(string); ok && path != "" {
				wsOpts["path"] = path
			}
			host := ""
			if v, ok := ws["host"].(string); ok && v != "" {
				host = v
			} else if headers, ok := ws["headers"].(map[string]any); ok {
				host = searchHost(headers)
			}
			if host != "" {
				wsOpts["headers"] = map[string]any{"Host": host}
			}
		}
		if len(wsOpts) > 0 {
			proxy["ws-opts"] = wsOpts
		}
		return true
	case "grpc":
		proxy["network"] = "grpc"
		grpc, _ := stream["grpcSettings"].(map[string]any)
		grpcOpts := map[string]any{}
		if grpc != nil {
			if serviceName, ok := grpc["serviceName"].(string); ok && serviceName != "" {
				grpcOpts["grpc-service-name"] = serviceName
			}
		}
		if len(grpcOpts) > 0 {
			proxy["grpc-opts"] = grpcOpts
		}
		return true
	case "httpupgrade": // mihomo runs it as a websocket variant
		settings, _ := stream["httpupgradeSettings"].(map[string]any)
		opts := map[string]any{"v2ray-http-upgrade": true}
		if path, _ := settings["path"].(string); path != "" {
			opts["path"] = path
		}
		host, _ := settings["host"].(string)
		if host == "" {
			host = searchHost(settings["headers"])
		}
		if host != "" {
			opts["headers"] = map[string]any{"Host": host}
		}
		proxy["network"], proxy["ws-opts"] = "ws", opts
		return true
	case "xhttp":
		settings, _ := stream["xhttpSettings"].(map[string]any)
		proxy["network"], proxy["xhttp-opts"] = "xhttp", xhttpClashOpts(settings)
		return true
	default:
		return false
	}
}

// xhttpClashOpts maps the client-side xhttpSettings to mihomo's xhttp-opts
// (from upstream v3.13.0). Server-only fields are left out on purpose.
func xhttpClashOpts(xhttp map[string]any) map[string]any {
	opts := map[string]any{}
	// the old session names are what the 2.9 forms save
	for _, f := range []struct{ src, dst, skip string }{
		{"path", "path", ""},
		{"mode", "mode", ""},
		{"host", "host", ""},
		{"xPaddingBytes", "x-padding-bytes", ""},
		{"uplinkHTTPMethod", "uplink-http-method", ""},
		{"sessionPlacement", "session-placement", ""},
		{"sessionKey", "session-key", ""},
		{"sessionIDPlacement", "session-placement", ""},
		{"sessionIDKey", "session-key", ""},
		{"sessionIDTable", "session-table", ""},
		{"sessionIDLength", "session-length", ""},
		{"seqPlacement", "seq-placement", ""},
		{"seqKey", "seq-key", ""},
		{"uplinkDataPlacement", "uplink-data-placement", ""},
		{"uplinkDataKey", "uplink-data-key", ""},
		{"scMaxEachPostBytes", "sc-max-each-post-bytes", "1000000"},
		{"scMinPostsIntervalMs", "sc-min-posts-interval-ms", "30"},
	} {
		if v, _ := xhttp[f.src].(string); v != "" && v != f.skip {
			opts[f.dst] = v
		}
	}
	headers, _ := xhttp["headers"].(map[string]any)
	if opts["host"] == nil {
		if host := searchHost(headers); host != "" {
			opts["host"] = host
		}
	}
	others := map[string]any{}
	for k, v := range headers {
		if !strings.EqualFold(k, "host") {
			others[k] = v
		}
	}
	if len(others) > 0 {
		opts["headers"] = others
	}
	if v, _ := xhttp["noGRPCHeader"].(bool); v {
		opts["no-grpc-header"] = true
	}
	if v, _ := xhttp["xPaddingObfsMode"].(bool); v {
		opts["x-padding-obfs-mode"] = true
		for src, dst := range map[string]string{
			"xPaddingKey": "x-padding-key", "xPaddingHeader": "x-padding-header",
			"xPaddingPlacement": "x-padding-placement", "xPaddingMethod": "x-padding-method",
		} {
			if v, _ := xhttp[src].(string); v != "" {
				opts[dst] = v
			}
		}
	}
	if v, ok := xhttp["uplinkChunkSize"].(float64); ok && v > 0 {
		opts["uplink-chunk-size"] = int(v)
	}
	if xmux, ok := xhttp["xmux"].(map[string]any); ok {
		if reuse := clashReuseSettings(xmux); len(reuse) > 0 {
			opts["reuse-settings"] = reuse
		}
	}
	if down, ok := xhttp["downloadSettings"].(map[string]any); ok {
		opts["download-settings"] = clashDownloadSettings(down)
	}
	return opts
}

// obfsPlugin returns mihomo's obfs options for a TCP HTTP header it can speak to.
func obfsPlugin(stream map[string]any) (map[string]any, bool) {
	tcp, _ := stream["tcpSettings"].(map[string]any)
	header, _ := tcp["header"].(map[string]any)
	if header["type"] != "http" {
		return nil, false
	}
	request, _ := header["request"].(map[string]any)
	var paths []any
	switch p := request["path"].(type) {
	case []any:
		paths = p
	case string: // hand-written JSON; the core also takes a comma separated string
		for _, path := range strings.Split(p, ",") {
			paths = append(paths, path)
		}
	}
	if len(paths) > 0 && !slices.Contains(paths, any("/")) {
		return nil, false
	}
	opts := map[string]any{"mode": "http"}
	headers, _ := request["headers"].(map[string]any)
	for name, value := range headers {
		if list, ok := value.([]any); ok && len(list) > 0 {
			value = list[0]
		}
		if host, ok := value.(string); ok && strings.EqualFold(name, "host") && host != "" {
			opts["host"] = host
		}
	}
	return opts, true
}

// uniqueNames numbers repeated names: a Clash client rejects the whole file otherwise.
func uniqueNames(proxies []map[string]any) {
	used := map[string]bool{"DIRECT": true, "PROXY": true}
	for _, proxy := range proxies {
		name, _ := proxy["name"].(string)
		if name == "" {
			continue
		}
		unique := name
		for n := 2; used[unique]; n++ {
			unique = fmt.Sprintf("%s %d", name, n)
		}
		used[unique] = true
		proxy["name"] = unique
	}
}

func (s *SubClashService) applySecurity(proxy map[string]any, security string, stream map[string]any) bool {
	switch security {
	case "", "none":
		proxy["tls"] = false
		return true
	case "tls":
		proxy["tls"] = true
		tlsSettings, _ := stream["tlsSettings"].(map[string]any)
		if tlsSettings != nil {
			if serverName, ok := tlsSettings["serverName"].(string); ok && serverName != "" {
				proxy["servername"] = serverName
				switch proxy["type"] {
				case "trojan":
					proxy["sni"] = serverName
				}
			}
			if fingerprint, ok := tlsSettings["fingerprint"].(string); ok && fingerprint != "" {
				proxy["client-fingerprint"] = fingerprint
			}
			applyClashCertChecks(proxy, tlsSettings)
		}
		return true
	case "reality":
		proxy["tls"] = true
		realitySettings, _ := stream["realitySettings"].(map[string]any)
		if realitySettings == nil {
			return false
		}
		if serverName, ok := realitySettings["serverName"].(string); ok && serverName != "" {
			proxy["servername"] = serverName
		}
		realityOpts := map[string]any{}
		if publicKey, ok := realitySettings["publicKey"].(string); ok && publicKey != "" {
			realityOpts["public-key"] = publicKey
		}
		if shortID, ok := realitySettings["shortId"].(string); ok && shortID != "" {
			realityOpts["short-id"] = shortID
		}
		if len(realityOpts) > 0 {
			// Xray 26.9.8+ rejects REALITY handshakes without an ML-KEM key share.
			realityOpts["support-x25519mlkem768"] = true
			proxy["reality-opts"] = realityOpts
		}
		proxy["client-fingerprint"] = "chrome" // mihomo needs one for REALITY
		if fingerprint, ok := realitySettings["fingerprint"].(string); ok && fingerprint != "" {
			proxy["client-fingerprint"] = fingerprint
		}
		return true
	default:
		return false
	}
}

func (s *SubClashService) streamData(stream string) map[string]any {
	var streamSettings map[string]any
	json.Unmarshal([]byte(stream), &streamSettings)
	websocketALPN(streamSettings)
	security, _ := streamSettings["security"].(string)
	switch security {
	case "tls":
		if tlsSettings, ok := streamSettings["tlsSettings"].(map[string]any); ok {
			streamSettings["tlsSettings"] = s.tlsData(tlsSettings)
		}
	case "reality":
		if realitySettings, ok := streamSettings["realitySettings"].(map[string]any); ok {
			streamSettings["realitySettings"] = s.realityData(realitySettings)
		}
	}
	delete(streamSettings, "sockopt")
	return streamSettings
}

func (s *SubClashService) tlsData(tData map[string]any) map[string]any {
	tlsData := make(map[string]any, 1)
	tlsClientSettings, _ := tData["settings"].(map[string]any)
	tlsData["serverName"] = tData["serverName"]
	tlsData["alpn"] = tData["alpn"]
	if fingerprint, ok := tlsClientSettings["fingerprint"].(string); ok {
		tlsData["fingerprint"] = fingerprint
	}
	clientCertChecks(tlsClientSettings, tlsData)
	return tlsData
}

func (s *SubClashService) realityData(rData map[string]any) map[string]any {
	rDataOut := make(map[string]any, 1)
	realityClientSettings, _ := rData["settings"].(map[string]any)
	if publicKey, ok := realityClientSettings["publicKey"].(string); ok {
		rDataOut["publicKey"] = publicKey
	}
	if fingerprint, ok := realityClientSettings["fingerprint"].(string); ok {
		rDataOut["fingerprint"] = fingerprint
	}
	if serverNames, ok := rData["serverNames"].([]any); ok && len(serverNames) > 0 {
		rDataOut["serverName"] = fmt.Sprint(serverNames[0])
	}
	if shortIDs, ok := rData["shortIds"].([]any); ok && len(shortIDs) > 0 {
		rDataOut["shortId"] = fmt.Sprint(shortIDs[0])
	}
	return rDataOut
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

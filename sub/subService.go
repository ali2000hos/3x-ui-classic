package sub

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/goccy/go-json"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// SubService provides business logic for generating subscription links and managing subscription data.
type SubService struct {
	sip022         bool
	linkReport     *subProfile
	address        string
	showInfo       bool
	infoNode       bool // usage and expiry go into a config of their own
	remarkModel    string
	remarkTemplate string         // names links by itself when set
	zone           *time.Location // of the dates in names; nil is the server's
	datepicker     string
	settingService service.SettingService
}

// NewSubService creates a new subscription service with the given configuration.
func NewSubService(showInfo bool, remarkModel string) *SubService {
	return &SubService{
		sip022:      false,
		showInfo:    showInfo,
		remarkModel: remarkModel,
	}
}

// GetSubs retrieves subscription links for a given subscription ID and host.
func (s SubService) GetSubs(subId string, host string) ([]string, int64, xray.ClientTraffic, error) {
	inbounds, err := s.getInboundsBySubId(subId)
	if err != nil {
		return nil, 0, xray.ClientTraffic{}, err
	}
	return s.linksFor(subId, host, inbounds)
}
func (s SubService) linksFor(subId, host string, inbounds []*model.Inbound) ([]string, int64, xray.ClientTraffic, error) {
	var err error
	s.address = host
	var result []string
	var traffic xray.ClientTraffic
	var lastOnline int64
	var hasEnabledClient bool
	var clientTraffics []xray.ClientTraffic
	var inService []string // emails of the clients that may use their external links

	if len(inbounds) == 0 {
		return nil, 0, traffic, common.NewError("No inbounds found with ", subId)
	}

	s.datepicker, err = s.settingService.GetDatepicker()
	if err != nil {
		s.datepicker = "gregorian"
	}
	counts := exportCounts{}
	var exits exitNames
	for _, inbound := range inbounds {
		clients, err := subscriptionClients(inbound)
		if err != nil {
			logger.Error("SubService - GetClients: Unable to get clients from inbound")
		}
		if clients == nil {
			continue
		}
		if len(inbound.Listen) > 0 && inbound.Listen[0] == '@' {
			listen, port, streamSettings, err := s.getFallbackMaster(inbound.Listen, inbound.StreamSettings)
			if err == nil {
				inbound.Listen = listen
				inbound.Port = port
				inbound.StreamSettings = streamSettings
			}
		}
		for _, client := range clients {
			if client.SubID == subId && client.Reverse == nil { // a tunnel client is not for users
				if client.Enable {
					hasEnabledClient = true
				}
				for _, entry := range destinations(inbound, client, &exits) {
					ordinal := counts.next(string(inbound.Protocol))
					link := s.safeLink(entry.inbound, client.Email)
					if link == "" {
						s.linkReport.omit(string(inbound.Protocol), ordinal, "no share link for protocol or invalid settings")
					}
					if link != "" {
						result = append(result, link)
					}
				}
				ct := s.getClientTraffics(inbound.ClientStats, client.Email)
				clientTraffics = append(clientTraffics, ct)
				if stillInService(client, ct) {
					inService = append(inService, client.Email)
				}
				if ct.LastOnline > lastOnline {
					lastOnline = ct.LastOnline
				}
			}
		}
	}

	result = uniqueLinks(append(result, s.externalLinks(inService)...))

	traffic = aggregateTraffic(clientTraffics)
	traffic.Enable = hasEnabledClient
	return result, lastOnline, traffic, nil
}

func trafficHeader(rows []xray.ClientTraffic) string {
	t := aggregateTraffic(rows)
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", t.Up, t.Down, t.Total, t.ExpiryTime/1000)
}

func aggregateTraffic(clientTraffics []xray.ClientTraffic) (traffic xray.ClientTraffic) {
	// Prepare statistics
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
	return traffic
}

// stillInService reports a client that is enabled, not expired and not used up. The core
// drops the others' own links; a link from elsewhere has to be withheld here.
func stillInService(client model.Client, traffic xray.ClientTraffic) bool {
	return client.Enable && (traffic.Email == "" || traffic.Enable) &&
		(client.ExpiryTime <= 0 || client.ExpiryTime > time.Now().UnixMilli()) &&
		(client.TotalGB <= 0 || traffic.Up+traffic.Down < client.TotalGB)
}

func (s *SubService) getInboundsBySubId(subId string) ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	// allow "hysteria2" so imports stored with the literal v2 protocol
	// string still surface here (#4081)
	err := db.Model(model.Inbound{}).Preload("ClientStats").Where(`id in (
		SELECT DISTINCT inbounds.id
		FROM inbounds,
			JSON_EACH(JSON_EXTRACT(inbounds.settings, '$.clients')) AS client
		WHERE
			protocol in ('vmess','vless','trojan','shadowsocks','hysteria','hysteria2','wireguard','masque','amneziawg','tuic','mtproto','trusttunnel','mieru','sing-box')
			AND JSON_EXTRACT(client.value, '$.subId') = ? AND enable = ?
	)`, subId, true).Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	// equal numbers, as before anyone sets one, keep the order of the query
	slices.SortStableFunc(inbounds, func(a, b *model.Inbound) int { return cmp.Compare(a.SubSortIndex, b.SubSortIndex) })
	return s.dropExcluded(inbounds), nil
}

// subClients returns the traffic row of every client that shares subId.
func (s *SubService) subClients(subId string) []xray.ClientTraffic {
	inbounds, err := s.getInboundsBySubId(subId)
	if err != nil {
		logger.Warning("sub: unable to list the subscription's clients:", err)
		return nil
	}
	var rows []xray.ClientTraffic
	for _, inbound := range inbounds {
		clients, err := subscriptionClients(inbound)
		if err != nil {
			continue
		}
		for _, client := range clients {
			if client.SubID == subId && client.Reverse == nil {
				row := s.getClientTraffics(inbound.ClientStats, client.Email)
				row.Email = client.Email
				rows = append(rows, row)
			}
		}
	}
	return rows
}

// onlineClients is replaced in tests.
var onlineClients = func() []string {
	// the list is not cleared when Xray stops
	if !(&service.XrayService{}).IsXrayRunning() {
		return nil
	}
	return (&service.InboundService{}).GetOnlineClients()
}

// isOnline reports whether any client of the subscription is connected now.
func (s *SubService) isOnline(subId string) bool {
	online := onlineClients()
	if len(online) == 0 {
		return false
	}
	return slices.ContainsFunc(s.subClients(subId), func(row xray.ClientTraffic) bool {
		return slices.Contains(online, row.Email)
	})
}

func (s *SubService) getClientTraffics(traffics []xray.ClientTraffic, email string) xray.ClientTraffic {
	for _, traffic := range traffics {
		if traffic.Email == email {
			return traffic
		}
	}
	return xray.ClientTraffic{}
}

func (s *SubService) getFallbackMaster(dest string, streamSettings string) (string, int, string, error) {
	db := database.GetDB()
	var inbound *model.Inbound
	err := db.Model(model.Inbound{}).
		Where("JSON_TYPE(settings, '$.fallbacks') = 'array'").
		Where("EXISTS (SELECT * FROM json_each(settings, '$.fallbacks') WHERE json_extract(value, '$.dest') = ?)", dest).
		Find(&inbound).Error
	if err != nil {
		return "", 0, "", err
	}

	var stream map[string]any
	json.Unmarshal([]byte(streamSettings), &stream)
	var masterStream map[string]any
	json.Unmarshal([]byte(inbound.StreamSettings), &masterStream)
	stream["security"] = masterStream["security"]
	stream["tlsSettings"] = masterStream["tlsSettings"]
	stream["externalProxy"] = masterStream["externalProxy"]
	modifiedStream, _ := json.MarshalIndent(stream, "", "  ")

	return inbound.Listen, inbound.Port, string(modifiedStream), nil
}

func (s *SubService) getLink(inbound *model.Inbound, email string) string {
	// no share link describes XDRIVE; the JSON subscription carries it
	if stream := unmarshalStreamSettings(inbound.StreamSettings); stream == nil || stream["network"] == "xdrive" {
		return ""
	}
	switch inbound.Protocol {
	case "vmess":
		return s.genVmessLink(inbound, email)
	case "vless":
		return s.genVlessLink(inbound, email)
	case "trojan":
		return s.genTrojanLink(inbound, email)
	case "shadowsocks":
		return s.genShadowsocksLink(inbound, email)
	case "hysteria", "hysteria2":
		return s.genHysteriaLink(inbound, email)
	case "amneziawg":
		return s.genAmneziaWGLink(inbound, email)
	case "wireguard":
		return s.genWireguardLink(inbound, email)
	case "masque":
		return s.genMasqueLink(inbound, email)
	case "tuic":
		return s.genTUICLink(inbound, email)
	case model.SingBox:
		return s.singLink(inbound, email)
	case model.Mieru:
		return service.MieruShare(inbound, email)
	case "trusttunnel":
		profile, e := service.TrustProfile(inbound, email)
		if e != nil {
			return ""
		}
		link, _ := profile.Link()
		return link
	case "mtproto":
		return s.genMTProtoLink(inbound, email)
	}
	return ""
}

// genMTProtoLink is the link Telegram itself opens; the client's id is its secret.
func (s *SubService) genMTProtoLink(inbound *model.Inbound, email string) string {
	clients, err := subscriptionClients(inbound)
	if err != nil {
		return ""
	}
	i := slices.IndexFunc(clients, func(c model.Client) bool { return c.Email == email })
	if i < 0 || clients[i].ID == "" {
		return ""
	}
	query := url.Values{}
	query.Set("server", s.resolveInboundAddress(inbound))
	query.Set("port", strconv.Itoa(inbound.Port))
	query.Set("secret", clients[i].ID)
	return "tg://proxy?" + query.Encode()
}

// Protocol link generators are intentionally ordered as:
// vmess -> vless -> trojan -> shadowsocks -> hysteria.
func (s *SubService) genVmessLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.VMESS {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	obj := map[string]any{
		"v":    "2",
		"add":  address,
		"port": inbound.Port,
		"type": "none",
	}
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	if isRealityStream(stream) {
		return "" // a vmess link has no fields for the REALITY key; the other formats carry it
	}
	network, _ := stream["network"].(string)
	applyVmessNetworkParams(stream, network, obj)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskObj(finalmask, obj)
	}
	security, _ := stream["security"].(string)
	obj["tls"] = security
	if security == "tls" {
		applyVmessTLSParams(stream, obj)
	}

	clients, _ := subscriptionClients(inbound)
	clientIndex := findClientIndex(clients, email)
	obj["id"] = clients[clientIndex].ID
	obj["scy"] = clients[clientIndex].Security

	externalProxies, _ := stream["externalProxy"].([]any)

	if len(externalProxies) > 0 {
		return s.buildVmessExternalProxyLinks(externalProxies, obj, inbound, email)
	}

	obj["ps"] = s.genRemark(inbound, email, "")
	return buildVmessLink(obj)
}

func (s *SubService) genVlessLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.VLESS {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	clients, _ := subscriptionClients(inbound)
	clientIndex := findClientIndex(clients, email)
	uuid := clients[clientIndex].ID
	port := inbound.Port
	streamNetwork := stream["network"].(string)
	params := make(map[string]string)
	params["type"] = streamNetwork

	// Add encryption parameter for VLESS from inbound settings
	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	if encryption, ok := settings["encryption"].(string); ok {
		params["encryption"] = encryption
	}

	applyShareNetworkParams(stream, streamNetwork, params)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
	}
	security, _ := stream["security"].(string)
	switch security {
	case "tls":
		applyShareTLSParams(stream, params)
	case "reality":
		applyShareRealityParams(stream, params, email+"/"+clients[clientIndex].SubID)
	default:
		params["security"] = "none"
	}
	if clients[clientIndex].Flow != "" && service.VLESSFlowAllowed(streamNetwork, security, settings) {
		params["flow"] = clients[clientIndex].Flow
	}

	externalProxies, _ := stream["externalProxy"].([]any)

	if len(externalProxies) > 0 {
		return s.buildExternalProxyURLLinks(
			externalProxies,
			params,
			security,
			func(dest string, port int) string {
				return fmt.Sprintf("vless://%s@%s", encodeUserinfo(uuid), hostPort(dest, port))
			},
			func(ep map[string]any) string {
				return s.genRemark(inbound, email, ep["remark"].(string))
			},
		)
	}

	link := fmt.Sprintf("vless://%s@%s", encodeUserinfo(uuid), hostPort(address, port))
	return buildLinkWithParams(link, params, s.genRemark(inbound, email, ""))
}

func (s *SubService) genTrojanLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.Trojan {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	clients, _ := subscriptionClients(inbound)
	clientIndex := findClientIndex(clients, email)
	password := clients[clientIndex].Password
	port := inbound.Port
	streamNetwork := stream["network"].(string)
	params := make(map[string]string)
	params["type"] = streamNetwork

	applyShareNetworkParams(stream, streamNetwork, params)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
	}
	security, _ := stream["security"].(string)
	switch security {
	case "tls":
		applyShareTLSParams(stream, params)
	case "reality":
		applyShareRealityParams(stream, params, email+"/"+clients[clientIndex].SubID)
		if streamNetwork == "tcp" && len(clients[clientIndex].Flow) > 0 {
			params["flow"] = clients[clientIndex].Flow
		}
	default:
		params["security"] = "none"
	}

	externalProxies, _ := stream["externalProxy"].([]any)

	if len(externalProxies) > 0 {
		return s.buildExternalProxyURLLinks(
			externalProxies,
			params,
			security,
			func(dest string, port int) string {
				return fmt.Sprintf("trojan://%s@%s", encodeUserinfo(password), hostPort(dest, port))
			},
			func(ep map[string]any) string {
				return s.genRemark(inbound, email, ep["remark"].(string))
			},
		)
	}

	link := fmt.Sprintf("trojan://%s@%s", encodeUserinfo(password), hostPort(address, port))
	return buildLinkWithParams(link, params, s.genRemark(inbound, email, ""))
}

func (s *SubService) genShadowsocksLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.Shadowsocks {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	if isRealityStream(stream) { // no ss:// client reads REALITY; the JSON subscription carries it
		return ""
	}
	clients, _ := subscriptionClients(inbound)

	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	inboundPassword, _ := settings["password"].(string)
	method, _ := settings["method"].(string)
	clientIndex := findClientIndex(clients, email)
	if method == "" || (method != "2022-blake3-chacha20-poly1305" && (clientIndex < 0 || clientIndex >= len(clients))) {
		return ""
	}
	streamNetwork, _ := stream["network"].(string)
	if streamNetwork == "" {
		streamNetwork = "tcp"
	}
	params := make(map[string]string)
	params["type"] = streamNetwork

	applyShareNetworkParams(stream, streamNetwork, params)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
	}

	security, _ := stream["security"].(string)
	if security == "tls" {
		applyShareTLSParams(stream, params)
	}

	var encPart string
	switch {
	case method == "2022-blake3-chacha20-poly1305": // single user: the inbound's key only
		encPart = fmt.Sprintf("%s:%s", method, inboundPassword)
	case strings.HasPrefix(method, "2022-"):
		encPart = fmt.Sprintf("%s:%s:%s", method, inboundPassword, clients[clientIndex].Password)
	default:
		encPart = fmt.Sprintf("%s:%s", method, clients[clientIndex].Password)
	}
	// URL-safe: a "/" of standard base64 would end the host part of the link

	userInfo := base64.RawURLEncoding.EncodeToString([]byte(encPart))
	if s.sip022 && strings.HasPrefix(method, "2022-") {
		userInfo = encodeUserinfo(method) + ":" + encodeUserinfo(inboundPassword)
		if method != "2022-blake3-chacha20-poly1305" {
			userInfo += ":" + encodeUserinfo(clients[clientIndex].Password)
		}
	}

	externalProxies, _ := stream["externalProxy"].([]any)

	if len(externalProxies) > 0 {
		proxyParams := cloneStringMap(params)
		proxyParams["security"] = security
		return s.buildExternalProxyURLLinks(
			externalProxies,
			proxyParams,
			security,
			func(dest string, port int) string {
				return fmt.Sprintf("ss://%s@%s", userInfo, hostPort(dest, port))
			},
			func(ep map[string]any) string {
				return s.genRemark(inbound, email, ep["remark"].(string))
			},
		)
	}

	link := fmt.Sprintf("ss://%s@%s", userInfo, hostPort(address, inbound.Port))
	return buildLinkWithParams(link, params, s.genRemark(inbound, email, ""))
}

func (s *SubService) genHysteriaLink(inbound *model.Inbound, email string) string {
	if !model.IsHysteria(inbound.Protocol) {
		return ""
	}
	var stream map[string]any
	json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	clients, _ := subscriptionClients(inbound)
	clientIndex := -1
	for i, client := range clients {
		if client.Email == email {
			clientIndex = i
			break
		}
	}
	auth := clients[clientIndex].Auth
	if auth == "" {
		hysteria, _ := stream["hysteriaSettings"].(map[string]any)
		auth, _ = hysteria["auth"].(string)
	}
	// the first ":" stays as it is, as in user:password
	userinfo := url.User(auth).String()
	if user, password, ok := strings.Cut(auth, ":"); ok {
		userinfo = url.UserPassword(user, password).String()
	}
	params := make(map[string]string)

	params["security"] = "tls"
	tlsSetting, _ := stream["tlsSettings"].(map[string]any)
	alpns, _ := tlsSetting["alpn"].([]any)
	var alpn []string
	for _, a := range alpns {
		alpn = append(alpn, a.(string))
	}
	if len(alpn) > 0 {
		params["alpn"] = strings.Join(alpn, ",")
	}
	if sniValue, ok := searchKey(tlsSetting, "serverName"); ok {
		params["sni"], _ = sniValue.(string)
	}

	tlsSettings, _ := searchKey(tlsSetting, "settings")
	if tlsSetting != nil {
		if fpValue, ok := searchKey(tlsSettings, "fingerprint"); ok {
			params["fp"], _ = fpValue.(string)
		}
		if insecure, ok := searchKey(tlsSettings, "allowInsecure"); ok {
			if insecure.(bool) {
				params["insecure"] = "1"
			}
		}
	}

	if pins := certPins(tlsSetting); pins != "" {
		params["pinSHA256"] = pins
	}
	if name := verifyCertName(tlsSetting); name != "" {
		params["vcn"] = name
	}
	if ech := echConfig(tlsSetting); ech != "" {
		params["ech"] = ech
	}

	// salamander obfs (Hysteria2). The panel-side link generator already
	// emits these; keep the subscription output in sync so a client has
	// the obfs password to match the server.
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
		if udpMasks, ok := finalmask["udp"].([]any); ok {
			for _, m := range udpMasks {
				mask, _ := m.(map[string]any)
				if mask == nil || mask["type"] != "salamander" {
					continue
				}
				settings, _ := mask["settings"].(map[string]any)
				if pw, ok := settings["password"].(string); ok && pw != "" {
					params["obfs"] = "salamander"
					params["obfs-password"] = pw
					if lo, hi, ok := geckoSizes(settings); ok {
						params["obfs"] = "gecko"
						params["minPacketSize"], params["maxPacketSize"] = strconv.Itoa(lo), strconv.Itoa(hi)
					}
					break
				}
			}
		}
	}

	// for apps that do not read fm
	if ports := hysteriaHopPorts(stream); ports != "" {
		params["mport"] = ports
	}

	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	version, _ := settings["version"].(float64)
	protocol := "hysteria2"
	if int(version) == 1 {
		protocol = "hysteria"
	}

	// Fan out one link per External Proxy entry if any. Previously this
	// generator ignored `externalProxy` entirely, so the link kept the
	// server's own IP/port even when the admin configured an alternate
	// endpoint (e.g. a CDN hostname + port that forwards to the node).
	// Matches the behaviour of genVlessLink / genTrojanLink / ….
	externalProxies, _ := stream["externalProxy"].([]any)
	if len(externalProxies) > 0 {
		links := make([]string, 0, len(externalProxies))
		for _, externalProxy := range externalProxies {
			ep, ok := externalProxy.(map[string]any)
			if !ok {
				continue
			}
			dest, _ := ep["dest"].(string)
			portF, okPort := ep["port"].(float64)
			if dest == "" || !okPort {
				continue
			}
			epRemark, _ := ep["remark"].(string)

			link := fmt.Sprintf("%s://%s@%s", protocol, userinfo, hostPort(dest, int(portF)))
			u, _ := url.Parse(link)
			q := u.Query()
			epParams := cloneStringMap(params)
			applyEndpointParams(epParams, ep, func(v string) string { return v })
			for k, v := range epParams {
				q.Add(k, v)
			}
			if ech := proxyECH(ep); ech != "" {
				q.Set("ech", ech)
			}
			u.RawQuery = q.Encode()
			u.Fragment = s.genRemark(inbound, email, epRemark)
			links = append(links, u.String())
		}
		return strings.Join(links, "\n")
	}

	// No external proxy configured — fall back to the request host.
	link := fmt.Sprintf("%s://%s@%s", protocol, userinfo, hostPort(s.resolveInboundAddress(inbound), inbound.Port))
	url, _ := url.Parse(link)
	q := url.Query()
	for k, v := range params {
		q.Add(k, v)
	}
	url.RawQuery = q.Encode()
	url.Fragment = s.genRemark(inbound, email, "")
	return url.String()
}

// hysteriaHopPorts returns the UDP port hopping range, "" when hopping is off. A udphop
// mask is where current cores keep it; the panel's form writes quicParams.udpHop.
func hysteriaHopPorts(stream map[string]any) string {
	finalmask, _ := stream["finalmask"].(map[string]any)
	masks, _ := finalmask["udp"].([]any)
	for _, raw := range masks {
		mask, _ := raw.(map[string]any)
		if mask["type"] != "udphop" {
			continue
		}
		settings, _ := mask["settings"].(map[string]any)
		if ports, _ := settings["remotePorts"].(string); strings.TrimSpace(ports) != "" {
			return strings.TrimSpace(ports)
		}
	}
	quic, _ := finalmask["quicParams"].(map[string]any)
	hop, _ := quic["udpHop"].(map[string]any)
	ports, _ := hop["ports"].(string)
	return strings.TrimSpace(ports)
}

// hostPort brackets IPv6 addresses; without that the link cannot be parsed.
func hostPort(host string, port int) string {
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

func (s *SubService) resolveInboundAddress(inbound *model.Inbound) string {
	// wildcard, loopback and unix socket listeners are not addresses a client can dial
	listen := model.ListenHost(inbound.Listen)
	if ip := net.ParseIP(listen); listen == "" || (ip != nil && (ip.IsUnspecified() || ip.IsLoopback())) ||
		listen == "localhost" || strings.HasPrefix(listen, "/") || strings.HasPrefix(listen, "@") {
		return s.address
	}
	return listen
}

func findClientIndex(clients []model.Client, email string) int {
	for i, client := range clients {
		if client.Email == email {
			return i
		}
	}
	return -1
}

func unmarshalStreamSettings(streamSettings string) map[string]any {
	var stream map[string]any
	json.Unmarshal([]byte(streamSettings), &stream)
	if stream == nil {
		return map[string]any{}
	}
	if service.NormalizeXHTTPDownload(stream) != nil {
		return nil
	}
	websocketALPN(stream)
	return stream
}

// websocketALPN drops "h2" from what a WebSocket client offers: the server would pick it,
// and the core then refuses the connection. The panel's TLS form offers it by default.
// An external proxy entry may name its own list, so those are filtered too.
func websocketALPN(stream map[string]any) {
	if stream["network"] != "ws" {
		return
	}
	entries, _ := stream["externalProxy"].([]any)
	tlsSettings, _ := stream["tlsSettings"].(map[string]any)
	for _, entry := range append(entries, any(tlsSettings)) {
		holder, _ := entry.(map[string]any)
		if offered, _ := holder["alpn"].([]any); slices.Contains(offered, any("h2")) {
			holder["alpn"] = slices.DeleteFunc(offered, func(v any) bool { return v == "h2" })
		}
	}
}

// API-created and imported inbounds may leave optional keys out; a missing one must not
// panic and take the whole subscription with it.
func pathOf(settings map[string]any) string {
	if path, ok := settings["path"].(string); ok {
		return path
	}
	return "/"
}

func firstPath(request map[string]any) string {
	list, _ := request["path"].([]any)
	if len(list) > 0 {
		if path, ok := list[0].(string); ok {
			return path
		}
	}
	return "/"
}

func applyPathAndHostParams(settings map[string]any, params map[string]string) {
	params["path"] = pathOf(settings)
	if host, ok := settings["host"].(string); ok && len(host) > 0 {
		params["host"] = host
	} else {
		headers, _ := settings["headers"].(map[string]any)
		params["host"] = searchHost(headers)
	}
}

func applyPathAndHostObj(settings map[string]any, obj map[string]any) {
	obj["path"] = pathOf(settings)
	if host, ok := settings["host"].(string); ok && len(host) > 0 {
		obj["host"] = host
	} else {
		headers, _ := settings["headers"].(map[string]any)
		obj["host"] = searchHost(headers)
	}
}

func applyShareNetworkParams(stream map[string]any, streamNetwork string, params map[string]string) {
	switch streamNetwork {
	case "tcp":
		tcp, _ := stream["tcpSettings"].(map[string]any)
		header, _ := tcp["header"].(map[string]any)
		typeStr, _ := header["type"].(string)
		if typeStr == "http" {
			request, _ := header["request"].(map[string]any)
			params["path"] = firstPath(request)
			headers, _ := request["headers"].(map[string]any)
			params["host"] = searchHost(headers)
			params["headerType"] = "http"
		}
	case "kcp":
		applyKcpShareParams(stream, params)
	case "ws":
		ws, _ := stream["wsSettings"].(map[string]any)
		applyPathAndHostParams(ws, params)
	case "grpc":
		grpc, _ := stream["grpcSettings"].(map[string]any)
		params["serviceName"], _ = grpc["serviceName"].(string)
		params["authority"], _ = grpc["authority"].(string)
		if multi, _ := grpc["multiMode"].(bool); multi {
			params["mode"] = "multi"
		}
	case "httpupgrade":
		httpupgrade, _ := stream["httpupgradeSettings"].(map[string]any)
		applyPathAndHostParams(httpupgrade, params)
	case "xhttp":
		xhttp, _ := stream["xhttpSettings"].(map[string]any)
		applyPathAndHostParams(xhttp, params)
		params["mode"], _ = xhttp["mode"].(string)
		applyXhttpPaddingParams(xhttp, params)
	}
}

func applyXhttpPaddingObj(xhttp map[string]any, obj map[string]any) {
	for _, field := range xhttpPlacementFields {
		if v, _ := xhttp[field].(string); v != "" {
			obj[field] = v
		}
	}
	for key, value := range xhttpSessionExtra(xhttp) {
		obj[key] = value
	}
	// VMess base64 JSON supports arbitrary keys; copy the padding
	// settings through so clients can match the server's xhttp
	// xPaddingBytes range and, when the admin opted into obfs
	// mode, the custom key / header / placement / method.
	if xpb, ok := xhttp["xPaddingBytes"].(string); ok && len(xpb) > 0 {
		obj["x_padding_bytes"] = xpb
	}
	if obfs, ok := xhttp["xPaddingObfsMode"].(bool); ok && obfs {
		obj["xPaddingObfsMode"] = true
		for _, field := range []string{"xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod"} {
			if v, ok := xhttp[field].(string); ok && len(v) > 0 {
				obj[field] = v
			}
		}
	}
	applyXhttpClientFields(xhttp, obj)
}

func applyVmessNetworkParams(stream map[string]any, network string, obj map[string]any) {
	obj["net"] = network
	switch network {
	case "tcp":
		tcp, _ := stream["tcpSettings"].(map[string]any)
		header, _ := tcp["header"].(map[string]any)
		typeStr, _ := header["type"].(string)
		if typeStr != "" { // clients reject an empty header type; the link already says "none"
			obj["type"] = typeStr
		}
		if typeStr == "http" {
			request, _ := header["request"].(map[string]any)
			obj["path"] = firstPath(request)
			headers, _ := request["headers"].(map[string]any)
			obj["host"] = searchHost(headers)
		}
	case "kcp":
		applyKcpShareObj(stream, obj)
	case "ws":
		ws, _ := stream["wsSettings"].(map[string]any)
		applyPathAndHostObj(ws, obj)
	case "grpc":
		grpc, _ := stream["grpcSettings"].(map[string]any)
		obj["path"], _ = grpc["serviceName"].(string)
		obj["authority"], _ = grpc["authority"].(string)
		if multi, _ := grpc["multiMode"].(bool); multi {
			obj["type"] = "multi"
		}
	case "httpupgrade":
		httpupgrade, _ := stream["httpupgradeSettings"].(map[string]any)
		applyPathAndHostObj(httpupgrade, obj)
	case "xhttp":
		xhttp, _ := stream["xhttpSettings"].(map[string]any)
		applyPathAndHostObj(xhttp, obj)
		obj["mode"], _ = xhttp["mode"].(string)
		if mode, _ := obj["mode"].(string); mode != "" {
			obj["type"] = mode // where v2rayN looks for it
		}
		applyXhttpPaddingObj(xhttp, obj)
	}
}

func applyShareTLSParams(stream map[string]any, params map[string]string) {
	params["security"] = "tls"
	tlsSetting, _ := stream["tlsSettings"].(map[string]any)
	alpns, _ := tlsSetting["alpn"].([]any)
	var alpn []string
	for _, a := range alpns {
		alpn = append(alpn, a.(string))
	}
	if len(alpn) > 0 {
		params["alpn"] = strings.Join(alpn, ",")
	}
	if sniValue, ok := searchKey(tlsSetting, "serverName"); ok {
		params["sni"], _ = sniValue.(string)
	}

	tlsSettings, _ := searchKey(tlsSetting, "settings")
	if tlsSetting != nil {
		if fpValue, ok := searchKey(tlsSettings, "fingerprint"); ok {
			params["fp"], _ = fpValue.(string)
		}
	}
	maps.Copy(params, tlsShareExtras(tlsSetting))
	if params["cs"] != "" {
		params["fp"] = fingerprintForCipherSuites(params["fp"], params["cs"])
	}
}

func applyVmessTLSParams(stream map[string]any, obj map[string]any) {
	tlsSetting, _ := stream["tlsSettings"].(map[string]any)
	alpns, _ := tlsSetting["alpn"].([]any)
	if len(alpns) > 0 {
		var alpn []string
		for _, a := range alpns {
			alpn = append(alpn, a.(string))
		}
		obj["alpn"] = strings.Join(alpn, ",")
	}
	if sniValue, ok := searchKey(tlsSetting, "serverName"); ok {
		obj["sni"], _ = sniValue.(string)
	}

	tlsSettings, _ := searchKey(tlsSetting, "settings")
	if tlsSetting != nil {
		if fpValue, ok := searchKey(tlsSettings, "fingerprint"); ok {
			obj["fp"], _ = fpValue.(string)
		}
	}
	for key, value := range tlsShareExtras(tlsSetting) {
		obj[key] = value
	}
	if cs, _ := obj["cs"].(string); cs != "" {
		fp, _ := obj["fp"].(string)
		obj["fp"] = fingerprintForCipherSuites(fp, cs)
	}
}

// clientSpiderX is a path of the client's own that stays the same on every fetch.
func clientSpiderX(client string) string {
	sum := sha256.Sum256([]byte("spiderX/" + client))
	return "/" + hex.EncodeToString(sum[:8])
}

func applyShareRealityParams(stream map[string]any, params map[string]string, client string) {
	params["security"] = "reality"
	realitySetting, _ := stream["realitySettings"].(map[string]any)
	realitySettings, _ := searchKey(realitySetting, "settings")
	if realitySetting != nil {
		if sniValue, ok := searchKey(realitySetting, "serverNames"); ok {
			sNames, _ := sniValue.([]any)
			params["sni"] = sNames[random.Num(len(sNames))].(string)
		}
		if pbkValue, ok := searchKey(realitySettings, "publicKey"); ok {
			params["pbk"], _ = pbkValue.(string)
		}
		if sidValue, ok := searchKey(realitySetting, "shortIds"); ok {
			shortIds, _ := sidValue.([]any)
			params["sid"] = shortIds[random.Num(len(shortIds))].(string)
		}
		if fpValue, ok := searchKey(realitySettings, "fingerprint"); ok {
			if fp, ok := fpValue.(string); ok && len(fp) > 0 {
				params["fp"] = fp
			}
		}
		if pqvValue, ok := searchKey(realitySettings, "mldsa65Verify"); ok {
			if pqv, ok := pqvValue.(string); ok && len(pqv) > 0 {
				params["pqv"] = pqv
			}
		}
		params["spx"] = clientSpiderX(client)
		// a path the admin typed wins; "/" is the untouched form default
		if value, ok := searchKey(realitySettings, "spiderX"); ok {
			if spx, ok := value.(string); ok && spx != "" && spx != "/" {
				params["spx"] = spx
			}
		}
	}
}

func buildVmessLink(obj map[string]any) string {
	jsonStr, _ := json.MarshalIndent(obj, "", "  ")
	return "vmess://" + base64.StdEncoding.EncodeToString(jsonStr)
}

func cloneVmessShareObj(baseObj map[string]any, newSecurity string) map[string]any {
	newObj := map[string]any{}
	for key, value := range baseObj {
		if !(newSecurity == "none" && tlsOnlyParam(key)) {
			newObj[key] = value
		}
	}
	return newObj
}

func (s *SubService) buildVmessExternalProxyLinks(externalProxies []any, baseObj map[string]any, inbound *model.Inbound, email string) string {
	var links strings.Builder
	for index, externalProxy := range externalProxies {
		ep, _ := externalProxy.(map[string]any)
		newSecurity, _ := ep["forceTls"].(string)
		newObj := cloneVmessShareObj(baseObj, newSecurity)
		newObj["ps"] = s.genRemark(inbound, email, ep["remark"].(string))
		newObj["add"] = ep["dest"].(string)
		newObj["port"] = int(ep["port"].(float64))

		if newSecurity != "same" {
			newObj["tls"] = newSecurity
		}
		if newObj["tls"] == "tls" {
			applyEndpointParams(newObj, ep, func(v string) any { return v })
			if ech := proxyECH(ep); ech != "" {
				newObj["ech"] = ech
			}
		}
		if index > 0 {
			links.WriteString("\n")
		}
		links.WriteString(buildVmessLink(newObj))
	}
	return links.String()
}

// URL.String re-encodes SIP022's second colon and unescapes + and =.
// Preserve the already escaped authority while still encoding queries and remarks.
func serializeShareURL(link string, u *url.URL) string {
	if strings.HasPrefix(link, "ss://2022-") {
		if _, user, ok := strings.Cut(link, "@"); ok && user != "" {
			prefix, _, _ := strings.Cut(link, "@")
			u.User = nil
			return prefix + "@" + strings.TrimPrefix(u.String(), "ss://")
		}
	}
	return u.String()
}

func buildLinkWithParams(link string, params map[string]string, fragment string) string {
	parsedURL, _ := url.Parse(link)
	q := parsedURL.Query()
	for k, v := range params {
		q.Add(k, v)
	}
	parsedURL.RawQuery = q.Encode()
	parsedURL.Fragment = fragment
	return serializeShareURL(link, parsedURL)
}

func buildLinkWithParamsAndSecurity(link string, params map[string]string, fragment, security string, omitTLSFields bool) string {
	parsedURL, _ := url.Parse(link)
	q := parsedURL.Query()
	for k, v := range params {
		if k == "security" {
			v = security
		}
		if omitTLSFields && tlsOnlyParam(k) {
			continue
		}
		q.Add(k, v)
	}
	parsedURL.RawQuery = q.Encode()
	parsedURL.Fragment = fragment
	return serializeShareURL(link, parsedURL)
}

func (s *SubService) buildExternalProxyURLLinks(
	externalProxies []any,
	params map[string]string,
	baseSecurity string,
	makeLink func(dest string, port int) string,
	makeRemark func(ep map[string]any) string,
) string {
	links := make([]string, 0, len(externalProxies))
	for _, externalProxy := range externalProxies {
		ep, _ := externalProxy.(map[string]any)
		newSecurity, _ := ep["forceTls"].(string)
		dest, _ := ep["dest"].(string)
		port := int(ep["port"].(float64))

		securityToApply := baseSecurity
		if newSecurity != "same" {
			securityToApply = newSecurity
		}

		epParams := params
		if securityToApply == "tls" {
			epParams = cloneStringMap(params)
			applyEndpointParams(epParams, ep, func(v string) string { return v })
			if ech := proxyECH(ep); ech != "" {
				epParams["ech"] = ech
			}
		}

		links = append(
			links,
			buildLinkWithParamsAndSecurity(
				makeLink(dest, port),
				epParams,
				makeRemark(ep),
				securityToApply,
				newSecurity == "none",
			),
		)
	}
	return strings.Join(links, "\n")
}

func cloneStringMap(source map[string]string) map[string]string {
	cloned := make(map[string]string, len(source))
	maps.Copy(cloned, source)
	return cloned
}

func (s *SubService) genRemark(inbound *model.Inbound, email string, extra string) string {
	return withExitName(inbound, s.clientRemark(inbound, email, extra))
}

func (s *SubService) clientRemark(inbound *model.Inbound, email string, extra string) string {
	if s.remarkTemplate != "" {
		return s.templateRemark(inbound, email, extra)
	}
	separationChar := string(s.remarkModel[0])
	orderChars := s.remarkModel[1:]
	orders := map[byte]string{
		'i': "",
		'e': "",
		'o': "",
	}
	if len(email) > 0 {
		orders['e'] = email
	}
	if len(inbound.Remark) > 0 {
		orders['i'] = inbound.Remark
	}
	if len(extra) > 0 {
		orders['o'] = extra
	}

	var remark []string
	for i := 0; i < len(orderChars); i++ {
		char := orderChars[i]
		order, exists := orders[char]
		if exists && order != "" {
			remark = append(remark, order)
		}
	}

	if s.showInfo {
		statsExist := false
		var stats xray.ClientTraffic
		for _, clientStat := range inbound.ClientStats {
			if clientStat.Email == email {
				stats = clientStat
				statsExist = true
				break
			}
		}

		// Get remained days
		if statsExist {
			if !stats.Enable {
				return fmt.Sprintf("⛔️N/A%s%s", separationChar, strings.Join(remark, separationChar))
			}
			if s.infoNode {
				return strings.Join(remark, separationChar)
			}
			if vol := stats.Total - (stats.Up + stats.Down); vol > 0 {
				remark = append(remark, fmt.Sprintf("%s%s", common.FormatTraffic(vol), "📊"))
			}
			if left := timeLeft(stats.ExpiryTime, time.Now().Unix()); left != "" {
				remark = append(remark, left)
			}
		}
	}
	return strings.Join(remark, separationChar)
}

// timeLeft formats a client's expiry (ms; negative is a duration that starts on
// first use) as the remaining days, hours or minutes. Zero means no expiry.
func timeLeft(expiry int64, now int64) string {
	var days, hours, minutes int64
	switch exp := expiry / 1000; {
	case exp > 0:
		remaining := exp - now
		days, hours, minutes = remaining/86400, (remaining%86400)/3600, (remaining%3600)/60
	case exp < 0:
		days, hours, minutes = exp/-86400, (exp%-86400)/3600, (exp%-3600)/60
	default:
		return ""
	}
	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf("%dD,%dH⏳", days, hours)
	case days > 0:
		return fmt.Sprintf("%dD⏳", days)
	case hours > 0:
		return fmt.Sprintf("%dH⏳", hours)
	}
	return fmt.Sprintf("%dM⏳", minutes)
}

// infoRemark is the name of the display-only config that carries the remaining
// traffic and time; empty when the option is off or there is nothing to report.
func (s *SubService) infoRemark(subId string) string {
	if !s.infoNode {
		return ""
	}
	rows := s.subClients(subId)
	if len(rows) == 0 {
		return ""
	}
	var used, total, expiry int64
	enabled, unlimited := false, false
	expiry = rows[0].ExpiryTime
	for _, row := range rows {
		used += row.Up + row.Down
		total += row.Total
		unlimited = unlimited || row.Total <= 0
		enabled = enabled || row.Enable
		if row.ExpiryTime != expiry {
			expiry = 0
		}
	}

	var parts []string
	if !enabled {
		parts = append(parts, "⛔️N/A")
	}
	if !unlimited {
		parts = append(parts, common.FormatTraffic(max(total-used, 0))+"📊")
	}
	now := time.Now().Unix()
	if expiry > 0 && expiry/1000 <= now {
		parts = append(parts, "0D⏳")
	} else {
		// a duration that has not started yet counts as running from now
		if expiry < 0 {
			expiry = now*1000 - expiry
		}
		if left := timeLeft(expiry, now); left != "" {
			parts = append(parts, left)
		}
	}
	return strings.Join(parts, s.remarkModel[:1])
}

// infoLink is a placeholder server; apps only show its name.
func infoLink(remark string) string {
	return "socks://127.0.0.1:1080#" + url.PathEscape(remark)
}

func searchKey(data any, key string) (any, bool) {
	switch val := data.(type) {
	case map[string]any:
		for k, v := range val {
			if k == key {
				return v, true
			}
			if result, ok := searchKey(v, key); ok {
				return result, true
			}
		}
	case []any:
		for _, v := range val {
			if result, ok := searchKey(v, key); ok {
				return result, true
			}
		}
	}
	return nil, false
}

var xhttpPlacementFields = []string{
	"uplinkHTTPMethod", "seqPlacement", "seqKey",
	"uplinkDataPlacement", "uplinkDataKey",
}

// xhttpSessionExtra is the session settings under the names current cores read and, for
// older client apps, the old ones; the inbound may be stored with either.
func xhttpSessionExtra(xhttp map[string]any) map[string]string {
	extra := map[string]string{}
	for from, to := range map[string]string{"sessionPlacement": "sessionIDPlacement", "sessionKey": "sessionIDKey"} {
		v, _ := xhttp[to].(string)
		if v == "" {
			v, _ = xhttp[from].(string)
		}
		if v != "" {
			extra[from], extra[to] = v, v
		}
	}
	table, _ := xhttp["sessionIDTable"].(string)
	length, _ := xhttp["sessionIDLength"].(string)
	if length = strings.TrimSpace(length); validSessionID(table, length) {
		extra["sessionIDTable"], extra["sessionIDLength"] = table, length
	}
	return extra
}

var (
	sessionIDTableChars = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	sessionIDRange      = regexp.MustCompile(`^(\d{1,3})(?:-(\d{1,3}))?$`)
	sessionIDTableSizes = map[string]int{
		"ALPHABET": 26, "Alphabet": 52, "BASE36": 36, "Base62": 62, "HEX": 16,
		"alphabet": 26, "base36": 36, "hex": 16, "number": 10,
	}
)

// validSessionID mirrors the panel's xhttpSessionId: the core does not start with fewer
// than 2^31 possible ids, a zero length or odd characters.
func validSessionID(table, length string) bool {
	parts := sessionIDRange.FindStringSubmatch(length)
	if parts == nil || !sessionIDTableChars.MatchString(table) {
		return false
	}
	from, _ := strconv.Atoi(parts[1])
	to := from
	if parts[2] != "" {
		to, _ = strconv.Atoi(parts[2])
	}
	from, to = min(from, to), max(from, to)
	if from <= 0 {
		return false
	}
	size, ok := sessionIDTableSizes[table]
	if !ok {
		size = len(table)
	}
	room := 0.0
	for k := from; k <= to && room < 1<<31; k++ {
		room += math.Pow(float64(size), float64(k))
	}
	return room >= 1<<31
}

// applyXhttpPaddingParams copies the xPadding* fields from an xhttpSettings
// map into the URL query params of a vless:// / trojan:// / ss:// link.
//
// Before this helper existed, only path / host / mode were propagated,
// so a server configured with a non-default xPaddingBytes (e.g. 80-600)
// or with xPaddingObfsMode=true + custom xPaddingKey / xPaddingHeader
// would silently diverge from the client: the client kept defaults,
// hit the server, and was rejected by its padding validation
// ("invalid padding" in the inbound log) — the client-visible symptom
// was "xhttp doesn't connect" on OpenWRT / sing-box.
//
// Two encodings are written so every popular client can read at least one:
//
//   - x_padding_bytes=<range>  — flat param, understood by sing-box and its
//     derivatives (Podkop, OpenWRT sing-box, Karing, NekoBox, …).
//   - extra=<url-encoded-json> — full xhttp settings blob, which is how
//     xray-core clients (v2rayNG, Happ, Furious, Exclave, …) pick up the
//     obfs-mode key / header / placement / method.
//
// Anything that doesn't map to a non-empty value is skipped, so simple
// inbounds (no custom padding) produce exactly the same URL as before.
func applyXhttpPaddingParams(xhttp map[string]any, params map[string]string) {
	if xhttp == nil {
		return
	}

	if xpb, ok := xhttp["xPaddingBytes"].(string); ok && len(xpb) > 0 {
		params["x_padding_bytes"] = xpb
	}

	extra := map[string]any{}
	if xpb, ok := xhttp["xPaddingBytes"].(string); ok && len(xpb) > 0 {
		extra["xPaddingBytes"] = xpb
	}
	if obfs, ok := xhttp["xPaddingObfsMode"].(bool); ok && obfs {
		extra["xPaddingObfsMode"] = true
		// The obfs-mode-only fields: only populate the ones the admin
		// actually set, so xray-core falls back to its own defaults for
		// the rest instead of seeing spurious empty strings.
		for _, field := range []string{"xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod"} {
			if v, ok := xhttp[field].(string); ok && len(v) > 0 {
				extra[field] = v
			}
		}
	}

	// the client must send its session and sequence ids where the server looks for them
	for _, field := range xhttpPlacementFields {
		if v, ok := xhttp[field].(string); ok && len(v) > 0 {
			extra[field] = v
		}
	}
	applyXhttpClientFields(xhttp, extra)

	for key, value := range xhttpSessionExtra(xhttp) {
		extra[key] = value
	}

	if len(extra) > 0 {
		// Karing drops the flat mode parameter when there is an extra
		if mode, _ := xhttp["mode"].(string); mode != "" {
			extra["mode"] = mode
		}
		if b, err := json.Marshal(extra); err == nil {
			params["extra"] = string(b)
		}
	}
}

var kcpMaskToHeaderType = map[string]string{
	"header-dns":       "dns",
	"header-dtls":      "dtls",
	"header-srtp":      "srtp",
	"header-utp":       "utp",
	"header-wechat":    "wechat-video",
	"header-wireguard": "wireguard",
}

var validFinalMaskUDPTypes = map[string]struct{}{
	"salamander":       {},
	"mkcp-aes128gcm":   {},
	"header-dns":       {},
	"header-dtls":      {},
	"header-srtp":      {},
	"header-utp":       {},
	"header-wechat":    {},
	"header-wireguard": {},
	"mkcp-original":    {},
	"mkcp-legacy":      {},
	"xdns":             {},
	"xicmp":            {},
	"noise":            {},
	"header-custom":    {},
}

var validFinalMaskTCPTypes = map[string]struct{}{
	"header-custom": {},
	"fragment":      {},
	"sudoku":        {},
}

// applyKcpShareParams reconstructs legacy KCP share-link fields from either
// the historical kcpSettings.header/seed shape or the current finalmask model.
// This keeps subscription output compatible while avoiding panics when older
// keys are absent from modern inbounds.
func applyKcpShareParams(stream map[string]any, params map[string]string) {
	extractKcpShareFields(stream).applyToParams(params)
}

func applyKcpShareObj(stream map[string]any, obj map[string]any) {
	extractKcpShareFields(stream).applyToObj(obj)
}

type kcpShareFields struct {
	headerType string
	seed       string
	mtu        int
	tti        int
}

func (f kcpShareFields) applyToParams(params map[string]string) {
	if f.headerType != "" && f.headerType != "none" {
		params["headerType"] = f.headerType
	}
	setStringParam(params, "seed", f.seed)
	setIntParam(params, "mtu", f.mtu)
	setIntParam(params, "tti", f.tti)
}

func (f kcpShareFields) applyToObj(obj map[string]any) {
	if f.headerType != "" && f.headerType != "none" {
		obj["type"] = f.headerType
	}
	setStringField(obj, "path", f.seed)
	setIntField(obj, "mtu", f.mtu)
	setIntField(obj, "tti", f.tti)
}

func extractKcpShareFields(stream map[string]any) kcpShareFields {
	fields := kcpShareFields{headerType: "none"}

	if kcp, ok := stream["kcpSettings"].(map[string]any); ok {
		if header, ok := kcp["header"].(map[string]any); ok {
			if value, ok := header["type"].(string); ok && value != "" {
				fields.headerType = value
			}
		}
		if value, ok := kcp["seed"].(string); ok && value != "" {
			fields.seed = value
		}
		if value, ok := readPositiveInt(kcp["mtu"]); ok {
			fields.mtu = value
		}
		if value, ok := readPositiveInt(kcp["tti"]); ok {
			fields.tti = value
		}
	}

	for _, rawMask := range normalizedFinalMaskUDPMasks(stream["finalmask"]) {
		mask, _ := rawMask.(map[string]any)
		if mask == nil {
			continue
		}
		maskType, _ := mask["type"].(string)
		if mapped, ok := kcpMaskToHeaderType[maskType]; ok {
			fields.headerType = mapped
			continue
		}

		switch maskType {
		case "mkcp-original":
			fields.seed = ""
		case "mkcp-aes128gcm":
			fields.seed = ""
			settings, _ := mask["settings"].(map[string]any)
			if value, ok := settings["password"].(string); ok && value != "" {
				fields.seed = value
			}
		}
	}

	return fields
}

func readPositiveInt(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, number > 0
	case int32:
		return int(number), number > 0
	case int64:
		return int(number), number > 0
	case float32:
		parsed := int(number)
		return parsed, parsed > 0
	case float64:
		parsed := int(number)
		return parsed, parsed > 0
	default:
		return 0, false
	}
}

func setStringParam(params map[string]string, key, value string) {
	if value == "" {
		delete(params, key)
		return
	}
	params[key] = value
}

func setIntParam(params map[string]string, key string, value int) {
	if value <= 0 {
		delete(params, key)
		return
	}
	params[key] = fmt.Sprintf("%d", value)
}

func setStringField(obj map[string]any, key, value string) {
	if value == "" {
		delete(obj, key)
		return
	}
	obj[key] = value
}

func setIntField(obj map[string]any, key string, value int) {
	if value <= 0 {
		delete(obj, key)
		return
	}
	obj[key] = value
}

// applyFinalMaskParams exports the finalmask payload as the compact
// `fm=<json>` share-link field used by v2rayN-compatible clients.
func applyFinalMaskParams(finalmask map[string]any, params map[string]string) {
	if fm, ok := marshalFinalMask(finalmask); ok {
		params["fm"] = fm
	}
}

func applyFinalMaskObj(finalmask map[string]any, obj map[string]any) {
	if fm, ok := marshalFinalMask(finalmask); ok {
		obj["fm"] = fm
	}
}

func marshalFinalMask(finalmask map[string]any) (string, bool) {
	normalized := normalizeFinalMask(finalmask)
	if !hasFinalMaskContent(normalized) {
		return "", false
	}
	// client cores refuse the mask names the database keeps
	raw, err := json.Marshal(map[string]any{"finalmask": normalized})
	if err != nil {
		return "", false
	}
	var translated struct{ Finalmask json.RawMessage }
	if json.Unmarshal(xraycompat.StreamJSON(raw), &translated) != nil {
		return "", false
	}
	return string(translated.Finalmask), true
}

func normalizeFinalMask(finalmask map[string]any) map[string]any {
	tcpMasks := normalizedFinalMaskTCPMasks(finalmask)
	udpMasks := normalizedFinalMaskUDPMasks(finalmask)
	quicParams, hasQuicParams := finalmask["quicParams"].(map[string]any)

	if len(tcpMasks) == 0 && len(udpMasks) == 0 && !hasQuicParams {
		return nil
	}

	result := map[string]any{}
	if len(tcpMasks) > 0 {
		result["tcp"] = tcpMasks
	}
	if len(udpMasks) > 0 {
		result["udp"] = udpMasks
	}
	if hasQuicParams && len(quicParams) > 0 {
		result["quicParams"] = quicParams
	}
	return result
}

func normalizedFinalMaskTCPMasks(value any) []any {
	finalmask, _ := value.(map[string]any)
	if finalmask == nil {
		return nil
	}
	rawMasks, _ := finalmask["tcp"].([]any)
	if len(rawMasks) == 0 {
		return nil
	}

	normalized := make([]any, 0, len(rawMasks))
	for _, rawMask := range rawMasks {
		mask, _ := rawMask.(map[string]any)
		if mask == nil {
			continue
		}
		maskType, _ := mask["type"].(string)
		if _, ok := validFinalMaskTCPTypes[maskType]; !ok || maskType == "" {
			continue
		}

		normalizedMask := map[string]any{"type": maskType}
		if settings, ok := mask["settings"].(map[string]any); ok && len(settings) > 0 {
			normalizedMask["settings"] = settings
		}
		normalized = append(normalized, normalizedMask)
	}

	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

func normalizedFinalMaskUDPMasks(value any) []any {
	finalmask, _ := value.(map[string]any)
	if finalmask == nil {
		return nil
	}
	rawMasks, _ := finalmask["udp"].([]any)
	if len(rawMasks) == 0 {
		return nil
	}

	normalized := make([]any, 0, len(rawMasks))
	for _, rawMask := range rawMasks {
		mask, _ := rawMask.(map[string]any)
		if mask == nil {
			continue
		}
		maskType, _ := mask["type"].(string)
		if _, ok := validFinalMaskUDPTypes[maskType]; !ok || maskType == "" {
			continue
		}

		normalizedMask := map[string]any{"type": maskType}
		if settings, ok := mask["settings"].(map[string]any); ok && len(settings) > 0 {
			normalizedMask["settings"] = settings
		}
		normalized = append(normalized, normalizedMask)
	}

	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

func hasFinalMaskContent(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case string:
		return len(v) > 0
	case map[string]any:
		for _, item := range v {
			if hasFinalMaskContent(item) {
				return true
			}
		}
		return false
	case []any:
		return slices.ContainsFunc(v, hasFinalMaskContent)
	default:
		return true
	}
}

func searchHost(headers any) string {
	data, _ := headers.(map[string]any)
	for k, v := range data {
		if strings.EqualFold(k, "host") {
			switch v.(type) {
			case []any:
				hosts, _ := v.([]any)
				if len(hosts) > 0 {
					return hosts[0].(string)
				} else {
					return ""
				}
			case any:
				return v.(string)
			}
		}
	}

	return ""
}

// PageData is a view model for subpage.html
// PageData contains data for rendering the subscription information page.
type PageData struct {
	Host         string
	BasePath     string
	SId          string
	Enabled      bool
	Download     string
	Upload       string
	Total        string
	Used         string
	Remained     string
	Expire       int64
	LastOnline   int64
	Datepicker   string
	DownloadByte int64
	UploadByte   int64
	TotalByte    int64
	SubUrl       string
	SubJsonUrl   string
	SubClashUrl  string
	Result       []string
}

// ResolveRequest extracts scheme and host info from request/headers consistently.
// ResolveRequest extracts scheme, host, and header information from an HTTP request.
func (s *SubService) ResolveRequest(c *gin.Context) (scheme string, host string, hostWithPort string, hostHeader string) {
	// scheme
	scheme = "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}

	// base host (no port)
	if h, err := getHostFromXFH(c.GetHeader("X-Forwarded-Host")); err == nil && h != "" {
		host = h
	}
	if host == "" {
		var err error
		host, _, err = net.SplitHostPort(c.Request.Host)
		if err != nil {
			host = c.Request.Host
		}
	}

	// host:port for URLs
	hostWithPort = c.GetHeader("X-Forwarded-Host")
	if hostWithPort == "" {
		hostWithPort = c.Request.Host
	}
	if hostWithPort == "" {
		hostWithPort = host
	}

	// header display host
	hostHeader = c.GetHeader("X-Forwarded-Host")
	if hostHeader == "" {
		hostHeader = host
	}
	return
}

// BuildURLs constructs absolute subscription and JSON subscription URLs for a given subscription ID.
// It prioritizes configured URIs, then individual settings, and finally falls back to request-derived components.
func (s *SubService) BuildURLs(scheme, hostWithPort, subPath, subJsonPath, subClashPath, subId string) (subURL, subJsonURL, subClashURL string) {
	if subId == "" {
		return "", "", ""
	}

	configuredSubURI, _ := s.settingService.GetSubURI()
	configuredSubJsonURI, _ := s.settingService.GetSubJsonURI()
	configuredSubClashURI, _ := s.settingService.GetSubClashURI()

	var baseScheme, baseHostWithPort string
	if configuredSubURI == "" || configuredSubJsonURI == "" || configuredSubClashURI == "" {
		baseScheme, baseHostWithPort = s.getBaseSchemeAndHost(scheme, hostWithPort)
	}

	subURL = s.buildSingleURL(configuredSubURI, baseScheme, baseHostWithPort, subPath, subId)
	subJsonURL = s.buildSingleURL(configuredSubJsonURI, baseScheme, baseHostWithPort, subJsonPath, subId)
	subClashURL = s.buildSingleURL(configuredSubClashURI, baseScheme, baseHostWithPort, subClashPath, subId)

	return subURL, subJsonURL, subClashURL
}

// getBaseSchemeAndHost determines the base scheme and host from settings or falls back to request values
func (s *SubService) getBaseSchemeAndHost(requestScheme, requestHostWithPort string) (string, string) {
	subDomain, err := s.settingService.GetSubDomain()
	if err != nil || subDomain == "" {
		return requestScheme, requestHostWithPort
	}

	// Get port and TLS settings
	subPort, _ := s.settingService.GetSubPort()
	subKeyFile, _ := s.settingService.GetSubKeyFile()
	subCertFile, _ := s.settingService.GetSubCertFile()

	// Determine scheme from TLS configuration
	scheme := "http"
	if subKeyFile != "" && subCertFile != "" {
		scheme = "https"
	}

	// Build host:port, always include port for clarity
	hostWithPort := fmt.Sprintf("%s:%d", subDomain, subPort)

	return scheme, hostWithPort
}

// buildSingleURL constructs a single URL using configured URI or base components
func (s *SubService) buildSingleURL(configuredURI, baseScheme, baseHostWithPort, basePath, subId string) string {
	if configuredURI != "" {
		return s.joinPathWithID(configuredURI, subId)
	}

	baseURL := fmt.Sprintf("%s://%s", baseScheme, baseHostWithPort)
	return s.joinPathWithID(baseURL+basePath, subId)
}

// joinPathWithID safely joins a base path with a subscription ID
func (s *SubService) joinPathWithID(basePath, subId string) string {
	if strings.HasSuffix(basePath, "/") {
		return basePath + subId
	}
	return basePath + "/" + subId
}

// BuildPageData parses header and prepares the template view model.
// BuildPageData constructs page data for rendering the subscription information page.
func (s *SubService) BuildPageData(subId string, hostHeader string, traffic xray.ClientTraffic, lastOnline int64, subs []string, subURL, subJsonURL, subClashURL string, basePath string) PageData {
	download := common.FormatTraffic(traffic.Down)
	upload := common.FormatTraffic(traffic.Up)
	total := "∞"
	used := common.FormatTraffic(traffic.Up + traffic.Down)
	remained := ""
	if traffic.Total > 0 {
		total = common.FormatTraffic(traffic.Total)
		left := max(traffic.Total-(traffic.Up+traffic.Down), 0)
		remained = common.FormatTraffic(left)
	}

	datepicker := s.datepicker
	if datepicker == "" {
		datepicker = "gregorian"
	}

	return PageData{
		Host:         hostHeader,
		BasePath:     basePath,
		SId:          subId,
		Enabled:      traffic.Enable,
		Download:     download,
		Upload:       upload,
		Total:        total,
		Used:         used,
		Remained:     remained,
		Expire:       traffic.ExpiryTime / 1000,
		LastOnline:   lastOnline,
		Datepicker:   datepicker,
		DownloadByte: traffic.Down,
		UploadByte:   traffic.Up,
		TotalByte:    traffic.Total,
		SubUrl:       subURL,
		SubJsonUrl:   subJsonURL,
		SubClashUrl:  subClashURL,
		Result:       subs,
	}
}

func getHostFromXFH(s string) (string, error) {
	if strings.Contains(s, ":") {
		realHost, _, err := net.SplitHostPort(s)
		if err != nil {
			return "", err
		}
		return realHost, nil
	}
	return s, nil
}

// encodeUserinfo escapes a client id or password for the part of a link before "@".
func encodeUserinfo(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

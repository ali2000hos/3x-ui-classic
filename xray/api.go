// Package xray provides integration with the Xray proxy core.
// It includes API client functionality, configuration management, traffic monitoring,
// and process control for Xray instances.
package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xtls/xray-core/proxy/wireguard"
	"maps"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"

	"github.com/xtls/xray-core/app/proxyman/command"
	statsService "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	_ "github.com/xtls/xray-core/core" // its init registers the transports the config builder looks up (KCP panics without)
	"github.com/xtls/xray-core/infra/conf"
	hysteriaAccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"google.golang.org/grpc"
)

// XrayAPI is a gRPC client for managing Xray core configuration, inbounds, outbounds, and statistics.
type XrayAPI struct {
	HandlerServiceClient *command.HandlerServiceClient
	StatsServiceClient   *statsService.StatsServiceClient
	grpcClient           *grpc.ClientConn
	isConnected          bool
}

func getRequiredUserString(user map[string]any, key string) (string, error) {
	value, ok := user[key]
	if !ok || value == nil {
		return "", fmt.Errorf("missing required user field %q", key)
	}

	strValue, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("invalid type for user field %q: %T", key, value)
	}

	return strValue, nil
}

func getOptionalUserString(user map[string]any, key string) (string, error) {
	value, ok := user[key]
	if !ok || value == nil {
		return "", nil
	}

	strValue, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("invalid type for user field %q: %T", key, value)
	}

	return strValue, nil
}

// Init connects to the Xray API server and initializes handler and stats service clients.
// The port names the API: the running core may serve it on a Unix socket instead.
func (x *XrayAPI) Init(apiPort int) error {
	if apiPort <= 0 || apiPort > math.MaxUint16 {
		return fmt.Errorf("invalid Xray API port: %d", apiPort)
	}

	conn, err := sharedAPIConn(apiAddress(apiPort))
	if err != nil {
		return fmt.Errorf("failed to connect to Xray API: %w", err)
	}

	x.grpcClient = conn
	x.isConnected = true

	hsClient := command.NewHandlerServiceClient(conn)
	ssClient := statsService.NewStatsServiceClient(conn)

	x.HandlerServiceClient = &hsClient
	x.StatsServiceClient = &ssClient

	return nil
}

var errNotConnected = errors.New("xray api is not connected")

// Close resets the XrayAPI client state. The connection is shared and stays open.
func (x *XrayAPI) Close() {
	x.grpcClient = nil
	x.HandlerServiceClient = nil
	x.StatsServiceClient = nil
	x.isConnected = false
}

// AddInbound adds a new inbound configuration to the Xray core via gRPC.
func (x *XrayAPI) AddInbound(inbound []byte) error {
	if x.HandlerServiceClient == nil {
		return errNotConnected
	}
	client := *x.HandlerServiceClient

	conf := new(conf.InboundDetourConfig)
	err := json.Unmarshal(xraycompat.Inbound(inbound), conf)
	if err != nil {
		logger.Debug("Failed to unmarshal inbound:", err)
		return err
	}
	config, err := conf.Build()
	if err != nil {
		logger.Debug("Failed to build inbound Detur:", err)
		return err
	}
	inboundConfig := command.AddInboundRequest{Inbound: config}

	_, err = client.AddInbound(context.Background(), &inboundConfig)

	return err
}

// DelInbound removes an inbound configuration from the Xray core by tag.
func (x *XrayAPI) DelInbound(tag string) error {
	if x.HandlerServiceClient == nil {
		return errNotConnected
	}
	client := *x.HandlerServiceClient
	_, err := client.RemoveInbound(context.Background(), &command.RemoveInboundRequest{
		Tag: tag,
	})
	return err
}

// reverseTag reads the tag from a settings object or a typed client's reverse.
func reverseTag(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	var parsed struct {
		Tag string `json:"tag"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return ""
	}
	return parsed.Tag
}

// AddUser adds a client to an inbound of the running core, with a destination user for
// every exit in its "exits".
func (x *XrayAPI) AddUser(protocol, inboundTag string, user map[string]any) error {
	if err := x.addUser(protocol, inboundTag, user); err != nil {
		return err
	}
	if reverseTag(user["reverse"]) != "" || !destination.Ready() {
		return nil
	}
	plain := maps.Clone(user)
	delete(plain, "reverse") // may hold a typed nil
	for _, variant := range destination.Variants(protocol, plain) {
		if err := x.addUser(protocol, inboundTag, variant); err != nil {
			return err
		}
	}
	return nil
}

func (x *XrayAPI) addUser(Protocol string, inboundTag string, user map[string]any) error {
	if x.HandlerServiceClient == nil {
		return errNotConnected
	}
	userEmail, err := getRequiredUserString(user, "email")
	if err != nil {
		return err
	}

	var account *serial.TypedMessage
	switch Protocol {
	case "vmess":
		userID, err := getRequiredUserString(user, "id")
		if err != nil {
			return err
		}

		account = serial.ToTypedMessage(&vmess.Account{
			Id: userID,
		})
	case "vless":
		userID, err := getRequiredUserString(user, "id")
		if err != nil {
			return err
		}

		userFlow, err := getOptionalUserString(user, "flow")
		if err != nil {
			return err
		}

		vlessAccount := &vless.Account{
			Id:   userID,
			Flow: userFlow,
		}
		// RemoveUser drops the account's reverse tunnel handler; without the tag
		// a re-added tunnel user also becomes a normal login.
		if tag := reverseTag(user["reverse"]); tag != "" {
			vlessAccount.Reverse = &vless.Reverse{Tag: tag}
		}
		// Add testseed if provided
		if testseedVal, ok := user["testseed"]; ok {
			if testseedArr, ok := testseedVal.([]any); ok && len(testseedArr) >= 4 {
				testseed := make([]uint32, len(testseedArr))
				for i, v := range testseedArr {
					if num, ok := v.(float64); ok {
						testseed[i] = uint32(num)
					}
				}
				vlessAccount.Testseed = testseed
			} else if testseedArr, ok := testseedVal.([]uint32); ok && len(testseedArr) >= 4 {
				vlessAccount.Testseed = testseedArr
			}
		}
		// Add testpre if provided (for outbound, but can be in user for compatibility)
		if testpreVal, ok := user["testpre"]; ok {
			if testpre, ok := testpreVal.(float64); ok && testpre > 0 {
				vlessAccount.Testpre = uint32(testpre)
			} else if testpre, ok := testpreVal.(uint32); ok && testpre > 0 {
				vlessAccount.Testpre = testpre
			}
		}
		account = serial.ToTypedMessage(vlessAccount)
	case "masque":
		password, err := getRequiredUserString(user, "password")
		if err != nil {
			return err
		}
		account = serial.ToTypedMessage(&masque.Account{Password: password})
	case "tuic":
		account = serial.ToTypedMessage(&trojan.Account{Password: TUICRelayPassword(userEmail)})
	case "trojan":
		password, err := getRequiredUserString(user, "password")
		if err != nil {
			return err
		}

		account = serial.ToTypedMessage(&trojan.Account{
			Password: password,
		})
	case "shadowsocks":
		cipher, err := getOptionalUserString(user, "cipher")
		if err != nil {
			return err
		}

		password, err := getRequiredUserString(user, "password")
		if err != nil {
			return err
		}

		account, err = shadowsocksAccount(cipher, password)
		if err != nil {
			return err
		}
	case "hysteria", "hysteria2":
		auth, err := getRequiredUserString(user, "auth")
		if err != nil {
			return err
		}

		account = serial.ToTypedMessage(&hysteriaAccount.Account{
			Auth: auth,
		})
	case "wireguard":
		account, err = wireguardAccount(user)
		if err != nil {
			return err
		}
	default:
		return nil
	}

	client := *x.HandlerServiceClient

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = client.AlterInbound(ctx, &command.AlterInboundRequest{
		Tag: inboundTag,
		Operation: serial.ToTypedMessage(&command.AddUserOperation{
			User: &protocol.User{
				Email:   userEmail,
				Account: account,
			},
		}),
	})
	return err
}

// shadowsocksAccount builds the account matching the inbound's cipher. The core casts
// whatever it receives, so an unknown cipher is an error and not a guess.
func shadowsocksAccount(cipher, password string) (*serial.TypedMessage, error) {
	var cipherType shadowsocks.CipherType
	switch name := strings.ToLower(cipher); {
	case strings.HasPrefix(name, "2022-"):
		return serial.ToTypedMessage(&shadowsocks_2022.Account{Key: password}), nil
	case name == "aes-128-gcm" || name == "aead_aes_128_gcm":
		cipherType = shadowsocks.CipherType_AES_128_GCM
	case name == "aes-256-gcm" || name == "aead_aes_256_gcm":
		cipherType = shadowsocks.CipherType_AES_256_GCM
	case name == "chacha20-poly1305" || name == "chacha20-ietf-poly1305" || name == "aead_chacha20_poly1305":
		cipherType = shadowsocks.CipherType_CHACHA20_POLY1305
	case name == "xchacha20-poly1305" || name == "xchacha20-ietf-poly1305" || name == "aead_xchacha20_poly1305":
		cipherType = shadowsocks.CipherType_XCHACHA20_POLY1305
	default:
		return nil, fmt.Errorf("shadowsocks: unknown cipher %q", cipher)
	}
	return serial.ToTypedMessage(&shadowsocks.Account{Password: password, CipherType: cipherType}), nil
}

// wireguardAccount builds the peer the core takes over the API: keys in hex and every
// address with its prefix length. A stored client carries the lists as []any.
func wireguardAccount(user map[string]any) (*serial.TypedMessage, error) {
	publicKey, err := getRequiredUserString(user, "publicKey")
	if err != nil {
		return nil, err
	}
	peer := &wireguard.PeerConfig{}
	if peer.PublicKey, err = conf.ParseWireGuardKey(publicKey); err != nil {
		return nil, err
	}
	if psk, _ := user["preSharedKey"].(string); psk != "" {
		if peer.PreSharedKey, err = conf.ParseWireGuardKey(psk); err != nil {
			return nil, err
		}
	}
	switch list := user["allowedIPs"].(type) {
	case []string:
		peer.AllowedIps = list
	case []any:
		for _, item := range list {
			if value, ok := item.(string); ok {
				peer.AllowedIps = append(peer.AllowedIps, value)
			}
		}
	}
	for _, value := range peer.AllowedIps {
		if _, err := netip.ParsePrefix(value); err != nil {
			return nil, err
		}
	}
	if len(peer.AllowedIps) == 0 {
		return nil, fmt.Errorf("wireguard: the client has no address")
	}
	var keepAlive int
	switch value := user["keepAlive"].(type) {
	case int:
		keepAlive = value
	case float64:
		keepAlive = int(value)
	}
	if keepAlive > 0 {
		peer.KeepAlive = strconv.Itoa(keepAlive)
	}
	return serial.ToTypedMessage(peer), nil
}

// RemoveUser removes a client from an inbound of the running core. Its destination users go
// first and for every exit the core may know, so none outlives the client.
func (x *XrayAPI) RemoveUser(inboundTag, email string) error {
	for _, id := range destination.Seen() {
		user := destination.Email(email, id)
		if err := x.removeUser(inboundTag, user); err != nil && !strings.Contains(strings.ToLower(err.Error()), "not found") {
			return err
		}
	}
	return x.removeUser(inboundTag, email)
}

func (x *XrayAPI) removeUser(inboundTag, email string) error {
	if x.HandlerServiceClient == nil {
		return errNotConnected
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	op := &command.RemoveUserOperation{Email: email}
	req := &command.AlterInboundRequest{
		Tag:       inboundTag,
		Operation: serial.ToTypedMessage(op),
	}

	_, err := (*x.HandlerServiceClient).AlterInbound(ctx, req)
	if err != nil {
		return fmt.Errorf("failed to remove user: %w", err)
	}

	return nil
}

// compiled once: GetTraffic runs on every traffic tick
var (
	trafficRegex       = regexp.MustCompile(`(inbound|outbound)>>>([^>]+)>>>traffic>>>(downlink|uplink)`)
	clientTrafficRegex = regexp.MustCompile(`user>>>([^>]+)>>>traffic>>>(downlink|uplink)`)
)

// GetTraffic queries traffic statistics from the Xray core, optionally resetting counters.
func (x *XrayAPI) GetTraffic(reset bool) ([]*Traffic, []*ClientTraffic, error) {
	if x.grpcClient == nil {
		return nil, nil, common.NewError("xray api is not initialized")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()

	if x.StatsServiceClient == nil {
		return nil, nil, common.NewError("xray StatusServiceClient is not initialized")
	}

	resp, err := (*x.StatsServiceClient).QueryStats(ctx, &statsService.QueryStatsRequest{Reset_: reset})
	if err != nil {
		logger.Debug("Failed to query Xray stats:", err)
		return nil, nil, err
	}

	tagTrafficMap := make(map[string]*Traffic)
	emailTrafficMap := make(map[string]*ClientTraffic)

	for _, stat := range resp.GetStat() {
		if stat.Value == 0 {
			continue // the core lists everyone it has seen since its start; idle rows would be rewritten on every tick
		}
		if matches := trafficRegex.FindStringSubmatch(stat.Name); len(matches) == 4 {
			processTraffic(matches, stat.Value, tagTrafficMap)
		} else if matches := clientTrafficRegex.FindStringSubmatch(stat.Name); len(matches) == 3 {
			processClientTraffic(matches, stat.Value, emailTrafficMap)
		}
	}
	return mapToSlice(tagTrafficMap), mapToSlice(emailTrafficMap), nil
}

// processTraffic aggregates a traffic stat into trafficMap using regex matches and value.
func processTraffic(matches []string, value int64, trafficMap map[string]*Traffic) {
	isInbound := matches[1] == "inbound"
	tag := matches[2]
	isDown := matches[3] == "downlink"

	if tag == "api" {
		return
	}

	key := matches[1] + ">" + tag // an inbound and an outbound may share a tag
	traffic, ok := trafficMap[key]
	if !ok {
		traffic = &Traffic{
			IsInbound:  isInbound,
			IsOutbound: !isInbound,
			Tag:        tag,
		}
		trafficMap[key] = traffic
	}

	if isDown {
		traffic.Down = value
	} else {
		traffic.Up = value
	}
}

// processClientTraffic updates clientTrafficMap with upload/download values for a client email.
func processClientTraffic(matches []string, value int64, clientTrafficMap map[string]*ClientTraffic) {
	email, _ := destination.Split(matches[1]) // all ways out of a client count as one
	isDown := matches[2] == "downlink"

	traffic, ok := clientTrafficMap[email]
	if !ok {
		traffic = &ClientTraffic{Email: email}
		clientTrafficMap[email] = traffic
	}

	if isDown {
		traffic.Down += value
	} else {
		traffic.Up += value
	}
}

// mapToSlice converts a map of pointers to a slice of pointers.
func mapToSlice[T any](m map[string]*T) []*T {
	result := make([]*T, 0, len(m))
	for _, v := range m {
		result = append(result, v)
	}
	return result
}

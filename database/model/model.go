// Package model defines the database models and data structures used by the 3x-ui panel.
package model

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Protocol represents the protocol type for Xray inbounds.
type Protocol string

// Protocol constants for different Xray inbound protocols
const (
	VMESS       Protocol = "vmess"
	VLESS       Protocol = "vless"
	Tunnel      Protocol = "tunnel"
	HTTP        Protocol = "http"
	Trojan      Protocol = "trojan"
	Shadowsocks Protocol = "shadowsocks"
	Mixed       Protocol = "mixed"
	WireGuard   Protocol = "wireguard"
	AmneziaWG   Protocol = "amneziawg"
	// UI stores Hysteria v1 and v2 both as "hysteria" and uses
	// settings.version to discriminate. Imports from outside the panel
	// can carry the literal "hysteria2" string, so IsHysteria below
	// accepts both.
	Hysteria  Protocol = "hysteria"
	Hysteria2 Protocol = "hysteria2"
	// MTProto (Telegram) is served by a separate program, not by Xray.
	SingBox     Protocol = "sing-box"
	TrustTunnel Protocol = "trusttunnel"
	Mieru       Protocol = "mieru"
	MTProto     Protocol = "mtproto"
	TUIC        Protocol = "tuic"
	MASQUE      Protocol = "masque"
)

// mtprotoBridge is the part of an MTProto inbound's settings that concerns Xray.
func (i *Inbound) mtprotoBridge() (port int) {
	var s struct {
		RouteThroughXray bool `json:"routeThroughXray"`
		RouteXrayPort    int  `json:"routeXrayPort"`
	}
	if i.Protocol != MTProto || json.Unmarshal([]byte(i.Settings), &s) != nil || !s.RouteThroughXray {
		return 0
	}
	return s.RouteXrayPort
}

// ListenHost drops the brackets an IPv6 listen address may have been typed with. A Unix
// socket path stays as it is.
func ListenHost(listen string) string {
	if strings.HasPrefix(listen, "[") {
		return strings.Trim(listen, "[]")
	}
	return listen
}

// OutsideXray reports an inbound of which the core's configuration has nothing.
func (i *Inbound) OutsideXray() bool {
	return i.Protocol == SingBox || i.Protocol == TrustTunnel || i.Protocol == Mieru || i.Protocol == AmneziaWG || i.Protocol == MTProto && i.mtprotoBridge() == 0
}

// IsHysteria returns true for both "hysteria" and "hysteria2".
// Use instead of a bare ==model.Hysteria check: a v2 inbound stored
// with the literal v2 string would otherwise fall through (#4081).
func IsHysteria(p Protocol) bool {
	return p == Hysteria || p == Hysteria2
}

// User represents a user account in the 3x-ui panel.
type User struct {
	Id       int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// Inbound represents an Xray inbound configuration with traffic statistics and settings.
type Inbound struct {
	VPNProfile           string               `json:"vpnProfile,omitempty" form:"vpnProfile" gorm:"default:''"`
	ClearVPN             bool                 `json:"clearVPN,omitempty" form:"clearVPN" gorm:"-"`
	Revision             string               `json:"revision,omitempty" form:"revision" gorm:"-"`
	Id                   int                  `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`                                                    // Unique identifier
	UserId               int                  `json:"-"`                                                                                               // Associated user ID
	Up                   int64                `json:"up" form:"up"`                                                                                    // Upload traffic in bytes
	Down                 int64                `json:"down" form:"down"`                                                                                // Download traffic in bytes
	Total                int64                `json:"total" form:"total"`                                                                              // Total traffic limit in bytes
	AllTime              int64                `json:"allTime" form:"allTime" gorm:"default:0"`                                                         // All-time traffic usage
	Remark               string               `json:"remark" form:"remark"`                                                                            // Human-readable remark
	Enable               bool                 `json:"enable" form:"enable" gorm:"index:idx_enable_traffic_reset,priority:1"`                           // Whether the inbound is enabled
	ExpiryTime           int64                `json:"expiryTime" form:"expiryTime"`                                                                    // Expiration timestamp
	TrafficReset         string               `json:"trafficReset" form:"trafficReset" gorm:"default:never;index:idx_enable_traffic_reset,priority:2"` // Traffic reset schedule
	LastTrafficResetTime int64                `json:"lastTrafficResetTime" form:"lastTrafficResetTime" gorm:"default:0"`                               // Last traffic reset timestamp
	TrafficResetDay      int                  `json:"trafficResetDay" form:"trafficResetDay" gorm:"default:1"`                                         // Day of month of a monthly reset
	KeepClientUsage      bool                 `json:"keepClientUsage" form:"keepClientUsage" gorm:"default:false"`                                     // A scheduled reset leaves client usage alone
	ExcludeFromSub       bool                 `json:"excludeFromSub" form:"excludeFromSub" gorm:"default:false"`                                       // Runs, but is left out of subscriptions
	SubSortIndex         int                  `json:"subSortIndex" form:"subSortIndex" gorm:"default:0"`                                               // Place of its links in a subscription, lower first
	ClientStats          []xray.ClientTraffic `gorm:"foreignKey:InboundId;references:Id" json:"clientStats" form:"clientStats"`                        // Client traffic statistics

	// Xray configuration fields
	Listen         string   `json:"listen" form:"listen"`
	Port           int      `json:"port" form:"port"`
	Protocol       Protocol `json:"protocol" form:"protocol"`
	Settings       string   `json:"settings" form:"settings"`
	StreamSettings string   `json:"streamSettings" form:"streamSettings"`
	Tag            string   `json:"tag" form:"tag" gorm:"unique"`
	Sniffing       string   `json:"sniffing" form:"sniffing"`
}

// OutboundTraffics tracks traffic statistics for Xray outbound connections.
type OutboundTraffics struct {
	Id    int    `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	Tag   string `json:"tag" form:"tag" gorm:"unique"`
	Up    int64  `json:"up" form:"up" gorm:"default:0"`
	Down  int64  `json:"down" form:"down" gorm:"default:0"`
	Total int64  `json:"total" form:"total" gorm:"default:0"`
}

// InboundClientIps stores IP addresses associated with inbound clients for access control.
type InboundClientIps struct {
	Id          int    `json:"id" gorm:"primaryKey;autoIncrement"`
	ClientEmail string `json:"clientEmail" form:"clientEmail" gorm:"unique"`
	Ips         string `json:"ips" form:"ips"`
}

// HistoryOfSeeders tracks which database seeders have been executed to prevent re-running.
type HistoryOfSeeders struct {
	Id         int    `json:"id" gorm:"primaryKey;autoIncrement"`
	SeederName string `json:"seederName"`
}

// GenXrayInboundConfig generates an Xray inbound configuration from the Inbound model.
func (i *Inbound) GenXrayInboundConfig() *xray.InboundConfig {
	listen := i.Listen
	// Default to 0.0.0.0 (all interfaces) when listen is empty
	// This ensures proper dual-stack IPv4/IPv6 binding in systems where bindv6only=0
	if listen == "" {
		listen = "0.0.0.0"
	}
	listen = fmt.Sprintf("\"%v\"", listen)
	// a routed MTProto inbound is, to the core, the SOCKS server its program dials out
	// through; the same tag lets routing rules name the inbound
	if port := i.mtprotoBridge(); port > 0 {
		return &xray.InboundConfig{
			Listen:   json_util.RawMessage(`"127.0.0.1"`),
			Port:     port,
			Protocol: "socks",
			Settings: json_util.RawMessage(`{"auth":"noauth","udp":false}`),
			Tag:      i.Tag,
			Sniffing: json_util.RawMessage(i.Sniffing),
		}
	}
	protocol := i.Protocol
	if IsHysteria(protocol) { // the core does not start with an imported "hysteria2"
		protocol = Hysteria
	}
	settings := i.Settings
	if protocol == Shadowsocks {
		settings = shadowsocksOverKCP(settings, i.StreamSettings)
	}
	return &xray.InboundConfig{
		Listen:         json_util.RawMessage(listen),
		Port:           i.Port,
		Protocol:       string(protocol),
		Settings:       json_util.RawMessage(settings),
		StreamSettings: json_util.RawMessage(listenerStream(i.StreamSettings)),
		Tag:            i.Tag,
		Sniffing:       json_util.RawMessage(i.Sniffing),
	}
}

// shadowsocksOverKCP leaves the port to mKCP. With "tcp,udp" the core opens a second UDP
// listener for plain Shadowsocks on it, and the kernel gives each connection to either one.
func shadowsocksOverKCP(settings, stream string) string {
	var transport struct{ Network string }
	if json.Unmarshal([]byte(stream), &transport) != nil || transport.Network != "kcp" && transport.Network != "mkcp" {
		return settings
	}
	var value map[string]any
	decoder := json.NewDecoder(strings.NewReader(settings))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return settings
	}
	if network, _ := value["network"].(string); !strings.Contains(network, "tcp") || !strings.Contains(network, "udp") {
		return settings
	}
	value["network"] = "tcp"
	out, err := json.Marshal(value)
	if err != nil {
		return settings
	}
	return string(out)
}

// listenerStream drops the XHTTP settings that are only for clients. The panel keeps
// them on the inbound for links and subscriptions; the core would still check them.
func listenerStream(stream string) string {
	if !strings.Contains(stream, `"xhttpSettings"`) && !strings.Contains(stream, `"splithttpSettings"`) {
		return stream
	}
	var value map[string]any
	decoder := json.NewDecoder(strings.NewReader(stream))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return stream
	}
	changed := false
	for _, field := range []string{"xhttpSettings", "splithttpSettings"} {
		xhttp, _ := value[field].(map[string]any)
		extra, _ := xhttp["extra"].(map[string]any)
		for _, settings := range []map[string]any{xhttp, extra} {
			for _, key := range []string{"xmux", "downloadSettings"} {
				if _, found := settings[key]; found {
					delete(settings, key)
					changed = true
				}
			}
		}
	}
	if !changed {
		return stream
	}
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return stream
	}
	return string(out)
}

// Setting stores key-value configuration settings for the 3x-ui panel.
type Setting struct {
	Id    int    `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	Key   string `json:"key" form:"key" gorm:"index"`
	Value string `json:"value" form:"value"`
}

type CustomGeoResource struct {
	Id            int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Type          string `json:"type" gorm:"not null;uniqueIndex:idx_custom_geo_type_alias;column:geo_type"`
	Alias         string `json:"alias" gorm:"not null;uniqueIndex:idx_custom_geo_type_alias"`
	Url           string `json:"url" gorm:"not null"`
	LocalPath     string `json:"localPath" gorm:"column:local_path"`
	LastUpdatedAt int64  `json:"lastUpdatedAt" gorm:"default:0;column:last_updated_at"`
	LastModified  string `json:"lastModified" gorm:"column:last_modified"`
	CreatedAt     int64  `json:"createdAt" gorm:"autoCreateTime;column:created_at"`
	UpdatedAt     int64  `json:"updatedAt" gorm:"autoUpdateTime;column:updated_at"`
}

type ClientReverse struct {
	Tag string `json:"tag"`
}

// GeoRule sends traffic to some places through one exit.
type GeoRule struct {
	Match []string `json:"match"` // geoip:, geosite:, domain names, addresses and networks
	Exit  string   `json:"exit"`  // id of an exit, or "block"
}

// Client represents a client configuration for Xray inbounds with traffic limits and settings.
type Client struct {
	ID           string         `json:"id,omitempty"`       // Unique client identifier
	Security     string         `json:"security"`           // Security method (e.g., "auto", "aes-128-gcm")
	Password     string         `json:"password,omitempty"` // Client password
	Flow         string         `json:"flow,omitempty"`     // Flow control (XTLS)
	Reverse      *ClientReverse `json:"reverse,omitempty"`  // VLESS simple reverse proxy settings
	Auth         string         `json:"auth,omitempty"`     // Auth password (Hysteria)
	Email        string         `json:"email"`              // Client email identifier
	SessionLimit int            `json:"sessionLimit,omitempty"`
	LimitIP      int            `json:"limitIp"`                      // IP limit for this client
	TotalGB      int64          `json:"totalGB" form:"totalGB"`       // Total traffic limit in GB
	ExpiryTime   int64          `json:"expiryTime" form:"expiryTime"` // Expiration timestamp
	Enable       bool           `json:"enable" form:"enable"`         // Whether the client is enabled
	TgID         int64          `json:"tgId" form:"tgId"`             // Telegram user ID for notifications
	SubID        string         `json:"subId" form:"subId"`           // Subscription identifier
	Comment      string         `json:"comment" form:"comment"`       // Client comment
	Reset        int            `json:"reset" form:"reset"`           // Reset period in days
	ResetMax     int            `json:"resetMax,omitempty"`           // Auto renewals allowed, 0 is unlimited
	// renew on the calendar instead of every Reset days; a day of the month wins over a weekday
	ResetDay     int `json:"resetDay,omitempty"`     // 1-31, clamped to short months
	ResetWeekday int `json:"resetWeekday,omitempty"` // 1 Monday to 7 Sunday
	// the client's own usage reset, apart from expiry and from the inbound's schedule
	TrafficReset    string `json:"trafficReset,omitempty"`    // hourly, daily, weekly, monthly or empty
	TrafficResetDay int    `json:"trafficResetDay,omitempty"` // day of month of a monthly reset
	CreatedAt       int64  `json:"created_at,omitempty"`      // Creation timestamp
	UpdatedAt       int64  `json:"updated_at,omitempty"`      // Last update timestamp
	// ids of the exits the client may choose between, see util/destination
	Exits []string `json:"exits,omitempty"`
	// where this client's traffic to some places goes, first match wins, before everything else
	Geo []GeoRule `json:"geo,omitempty"`

	// WireGuard clients
	PrivateKey       string   `json:"privateKey,omitempty"`
	PublicKey        string   `json:"publicKey,omitempty"`
	PreSharedKey     string   `json:"preSharedKey,omitempty"`
	AllowedIPs       []string `json:"allowedIPs,omitempty"` // tunnel addresses of the client
	KeepAlive        int      `json:"keepAlive,omitempty"`
	ClientAllowedIPs string   `json:"clientAllowedIPs,omitempty"` // routes written to the client file only
}

type AdminEvent struct {
	ID                              int64 `gorm:"primaryKey"`
	Actor                           int
	At                              int64
	Section, Action, Result, Change string
}

// ProtocolHour stores only inbound deltas. Client counters cover the same bytes.
type ProtocolHour struct {
	Hour     int64    `gorm:"primaryKey;autoIncrement:false"`
	UserID   int      `gorm:"primaryKey;autoIncrement:false"`
	Protocol Protocol `gorm:"primaryKey"`
	Bytes    int64
}

// InboundDay is the per-listener breakdown of recorded traffic, never an additional total.
type InboundDay struct {
	Day       int64 `gorm:"primaryKey;autoIncrement:false"`
	UserID    int   `gorm:"primaryKey;autoIncrement:false"`
	InboundID int   `gorm:"primaryKey;autoIncrement:false"`
	Bytes     int64
}

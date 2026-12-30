// Package entity defines data structures and entities used by the web layer of the 3x-ui panel.
package entity

import (
	"crypto/tls"
	"encoding/json"
	"math"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// Msg represents a standard API response message with success status, message text, and optional data object.
type Msg struct {
	Success bool   `json:"success"` // Indicates if the operation was successful
	Msg     string `json:"msg"`     // Response message text
	Obj     any    `json:"obj"`     // Optional data object
}

// AllSetting contains all configuration settings for the 3x-ui panel including web server, Telegram bot, and subscription settings.
type AllSetting struct {
	// Web server settings
	WebListen        string `json:"webListen" form:"webListen"`               // Web server listen IP address
	IpLimitAllowlist string `json:"ipLimitAllowlist" form:"ipLimitAllowlist"` // addresses and CIDRs the IP limit ignores
	WebDomain        string `json:"webDomain" form:"webDomain"`               // Web server domain for domain validation
	WebPort          int    `json:"webPort" form:"webPort"`                   // Web server port number
	WebCertFile      string `json:"webCertFile" form:"webCertFile"`           // Path to SSL certificate file for web server
	WebKeyFile       string `json:"webKeyFile" form:"webKeyFile"`             // Path to SSL private key file for web server
	WebBasePath      string `json:"webBasePath" form:"webBasePath"`           // Base path for web panel URLs
	SessionMaxAge    int    `json:"sessionMaxAge" form:"sessionMaxAge"`       // Session maximum age in minutes

	// UI settings
	PageSize    int    `json:"pageSize" form:"pageSize"`       // Number of items per page in lists
	ExpireDiff  int    `json:"expireDiff" form:"expireDiff"`   // Expiration warning threshold in days
	TrafficDiff int    `json:"trafficDiff" form:"trafficDiff"` // Traffic warning threshold percentage
	RemarkModel string `json:"remarkModel" form:"remarkModel"` // Remark model pattern for inbounds
	Datepicker  string `json:"datepicker" form:"datepicker"`   // Date picker format

	// Telegram bot settings
	TgBotEnable      bool   `json:"tgBotEnable" form:"tgBotEnable"`           // Enable Telegram bot notifications
	TgBotToken       string `json:"tgBotToken" form:"tgBotToken"`             // Telegram bot token
	TgBotProxy       string `json:"tgBotProxy" form:"tgBotProxy"`             // Proxy URL for Telegram bot
	TgBotAPIServer   string `json:"tgBotAPIServer" form:"tgBotAPIServer"`     // Custom API server for Telegram bot
	TgBotChatId      string `json:"tgBotChatId" form:"tgBotChatId"`           // Telegram chat ID for notifications
	TgRunTime        string `json:"tgRunTime" form:"tgRunTime"`               // Cron schedule for Telegram notifications
	TgBotBackup      bool   `json:"tgBotBackup" form:"tgBotBackup"`           // Enable database backup via Telegram
	TgBotLoginNotify bool   `json:"tgBotLoginNotify" form:"tgBotLoginNotify"` // Send login notifications
	TgCpu            int    `json:"tgCpu" form:"tgCpu"`                       // CPU usage threshold for alerts
	TgMemory         int    `json:"tgMemory" form:"tgMemory"`                 // Memory usage threshold for alerts, 0 is off
	TgLang           string `json:"tgLang" form:"tgLang"`                     // Telegram bot language

	MCPEnabled bool `json:"mcpEnabled" form:"mcpEnabled"`
	// Security settings
	WebSecurityHeaders bool   `json:"webSecurityHeaders" form:"webSecurityHeaders"` // Browser security headers, and refuse writes another site sends
	WebStrictOrigin    bool   `json:"webStrictOrigin" form:"webStrictOrigin"`       // Require the live connection to come from the same scheme, host and port
	SubRateLimit       int    `json:"subRateLimit" form:"subRateLimit"`             // Subscription requests of one address allowed per minute, 0 is off
	WebMaxConnsPerIP   int    `json:"webMaxConnsPerIP" form:"webMaxConnsPerIP"`     // Open panel connections allowed per address, 0 is off
	WebHstsDays        int    `json:"webHstsDays" form:"webHstsDays"`               // How long browsers are told to use only HTTPS for the panel, 0 is off
	LoginMaxFailures   int    `json:"loginMaxFailures" form:"loginMaxFailures"`     // Failed logins of one address and username allowed per 15 minutes, 0 is off
	TrustedProxies     string `json:"trustedProxies" form:"trustedProxies"`         // Proxies whose forwarded headers count, empty is anyone
	TimeLocation       string `json:"timeLocation" form:"timeLocation"`             // Time zone location
	TwoFactorEnable    bool   `json:"twoFactorEnable" form:"twoFactorEnable"`       // Enable two-factor authentication
	TwoFactorToken     string `json:"twoFactorToken" form:"twoFactorToken"`         // Two-factor authentication token

	// Subscription server settings
	SubEnable                   bool   `json:"subEnable" form:"subEnable"`         // Enable subscription server
	SubJsonEnable               bool   `json:"subJsonEnable" form:"subJsonEnable"` // Enable JSON subscription endpoint
	SubTitle                    string `json:"subTitle" form:"subTitle"`           // Subscription title
	SubSupportUrl               string `json:"subSupportUrl" form:"subSupportUrl"` // Subscription support URL
	SubProfileUrl               string `json:"subProfileUrl" form:"subProfileUrl"` // Subscription profile URL
	SubAnnounce                 string `json:"subAnnounce" form:"subAnnounce"`     // Subscription announce
	SubPageStyle                string `json:"subPageStyle" form:"subPageStyle"`
	SubThemeDir                 string `json:"subThemeDir" form:"subThemeDir"`                                 // Folder of the admin's own info page template
	SubEnableRouting            bool   `json:"subEnableRouting" form:"subEnableRouting"`                       // Enable routing for subscription
	SubRoutingRules             string `json:"subRoutingRules" form:"subRoutingRules"`                         // Subscription global routing rules (Only for Happ)
	SubIncyEnableRouting        bool   `json:"subIncyEnableRouting" form:"subIncyEnableRouting"`               // Add the routing line below to Incy's links
	SubIncyRoutingRules         string `json:"subIncyRoutingRules" form:"subIncyRoutingRules"`                 // incy:// routing deeplink
	SubIncyHeaders              string `json:"subIncyHeaders" form:"subIncyHeaders"`                           // "Name: value" lines sent to Incy
	SubListen                   string `json:"subListen" form:"subListen"`                                     // Subscription server listen IP
	SubPort                     int    `json:"subPort" form:"subPort"`                                         // Subscription server port
	SubPath                     string `json:"subPath" form:"subPath"`                                         // Base path for subscription URLs
	SubDomain                   string `json:"subDomain" form:"subDomain"`                                     // Domain for subscription server validation
	SubCertFile                 string `json:"subCertFile" form:"subCertFile"`                                 // SSL certificate file for subscription server
	SubKeyFile                  string `json:"subKeyFile" form:"subKeyFile"`                                   // SSL private key file for subscription server
	SubUpdates                  int    `json:"subUpdates" form:"subUpdates"`                                   // Subscription update interval in minutes
	SubExcludeInbounds          string `json:"subExcludeInbounds" form:"subExcludeInbounds"`                   // Inbound IDs left out of subscriptions, comma separated
	SubTrackLastFetch           bool   `json:"subTrackLastFetch" form:"subTrackLastFetch"`                     // Record when each client last fetched its subscription
	ExternalTrafficInformEnable bool   `json:"externalTrafficInformEnable" form:"externalTrafficInformEnable"` // Enable external traffic reporting
	ExternalTrafficInformURI    string `json:"externalTrafficInformURI" form:"externalTrafficInformURI"`       // URI for external traffic reporting
	ExternalTrafficInformEvery  int    `json:"externalTrafficInformEvery" form:"externalTrafficInformEvery"`   // Seconds between reports, 0 is every traffic tick
	RestartXrayOnClientDisable  bool   `json:"restartXrayOnClientDisable" form:"restartXrayOnClientDisable"`   // Immediate fallback when per-user revocation is unavailable
	PeriodicResetKeepUsage      bool   `json:"periodicResetKeepUsage" form:"periodicResetKeepUsage"`           // Scheduled inbound resets leave client usage alone
	PublicIpRefreshMinutes      int    `json:"publicIpRefreshMinutes" form:"publicIpRefreshMinutes"`           // 0 keeps the first detected public IP
	PublicIpv6Disabled          bool   `json:"publicIpv6Disabled" form:"publicIpv6Disabled"`                   // Skip public IPv6 detection
	PublicIpv4Override          string `json:"publicIpv4Override" form:"publicIpv4Override"`                   // Shown instead of the detected IPv4
	PublicIpv6Override          string `json:"publicIpv6Override" form:"publicIpv6Override"`                   // Shown instead of the detected IPv6
	SubEncrypt                  bool   `json:"subEncrypt" form:"subEncrypt"`                                   // Encrypt subscription responses
	SubShowInfo                 bool   `json:"subShowInfo" form:"subShowInfo"`                                 // Show client information in subscriptions
	SubInfoNode                 bool   `json:"subInfoNode" form:"subInfoNode"`                                 // Usage and expiry as a separate display-only config
	SubExpireInclusive          bool   `json:"subExpireInclusive" form:"subExpireInclusive"`                   // Show a day-1 midnight expiry as the last second of the month before
	SubRemarkTemplate           string `json:"subRemarkTemplate" form:"subRemarkTemplate"`                     // Template of link names; empty keeps the remark model
	SubHappHeaders              string `json:"subHappHeaders" form:"subHappHeaders"`                           // "Name: value" lines sent to Happ
	HappLinkEnable              bool   `json:"happLinkEnable" form:"happLinkEnable"`                           // Offer Happ crypt5 links of the subscription
	SubHideSettings             bool   `json:"subHideSettings" form:"subHideSettings"`                         // Ask Happ to hide the server settings
	SubHideProfileUrl           bool   `json:"subHideProfileUrl" form:"subHideProfileUrl"`                     // With no profile URL, announce none
	SubURI                      string `json:"subURI" form:"subURI"`                                           // Subscription server URI
	SubJsonPath                 string `json:"subJsonPath" form:"subJsonPath"`                                 // Path for JSON subscription endpoint
	SubJsonURI                  string `json:"subJsonURI" form:"subJsonURI"`                                   // JSON subscription server URI
	SubClashEnable              bool   `json:"subClashEnable" form:"subClashEnable"`                           // Enable Clash/Mihomo subscription endpoint
	SubClashPath                string `json:"subClashPath" form:"subClashPath"`                               // Path for Clash/Mihomo subscription endpoint
	SubClashURI                 string `json:"subClashURI" form:"subClashURI"`                                 // Clash/Mihomo subscription server URI
	SubClashLegacyPath          string `json:"subClashLegacyPath" form:"subClashLegacyPath"`                   // Extra path for old Clash clients, empty is off
	SubClashUserAgentRegex      string `json:"subClashUserAgentRegex" form:"subClashUserAgentRegex"`           // Apps matching this get Clash YAML on the sub URL, empty is off
	SubJsonUserAgentRegex       string `json:"subJsonUserAgentRegex" form:"subJsonUserAgentRegex"`             // Apps matching this get JSON on the sub URL, empty is off
	SubJsonFragment             string `json:"subJsonFragment" form:"subJsonFragment"`                         // JSON subscription fragment configuration
	SubJsonNoises               string `json:"subJsonNoises" form:"subJsonNoises"`                             // JSON subscription noise configuration
	SubJsonMux                  string `json:"subJsonMux" form:"subJsonMux"`                                   // JSON subscription mux configuration
	SubJsonRules                string `json:"subJsonRules" form:"subJsonRules"`
	SubClashRules               string `json:"subClashRules" form:"subClashRules"`       // Custom Clash/Mihomo rules or YAML, empty keeps MATCH only
	SubJsonLocalOnly            bool   `json:"subJsonLocalOnly" form:"subJsonLocalOnly"` // JSON subscription local proxy listens on 127.0.0.1 only
	SubJsonFinalMask            string `json:"subJsonFinalMask" form:"subJsonFinalMask"` // finalmask added to every JSON subscription proxy, empty is off
	SubSIP022                   bool   `json:"subSIP022" form:"subSIP022"`
	SubJsonProfiles             string `json:"subJsonProfiles" form:"subJsonProfiles"`
	SubJsonDns                  string `json:"subJsonDns" form:"subJsonDns"`           // Xray dns object of the JSON subscription, empty keeps 8.8.8.8
	SubJsonBalancer             string `json:"subJsonBalancer" form:"subJsonBalancer"` // load balancing profile of the JSON subscription, empty is off

	SmtpHost       string `json:"smtpHost" form:"smtpHost"`             // SMTP server for email alerts, empty is off
	SmtpPort       int    `json:"smtpPort" form:"smtpPort"`             // SMTP port
	SmtpUsername   string `json:"smtpUsername" form:"smtpUsername"`     // SMTP username
	SmtpPassword   string `json:"smtpPassword" form:"smtpPassword"`     // SMTP password
	SmtpFrom       string `json:"smtpFrom" form:"smtpFrom"`             // Sender address, empty uses the username
	SmtpTo         string `json:"smtpTo" form:"smtpTo"`                 // Recipient addresses, comma separated
	SmtpEncryption string `json:"smtpEncryption" form:"smtpEncryption"` // starttls, tls or none
	SmtpEvents     string `json:"smtpEvents" form:"smtpEvents"`         // Alerts sent by email, comma separated

	WebhookUrl    string `json:"webhookUrl" form:"webhookUrl"`       // WeCom robot or generic webhook for alerts, empty is off
	WebhookEvents string `json:"webhookEvents" form:"webhookEvents"` // Alerts sent to the webhook

	DiscordBotToken  string `json:"discordBotToken" form:"discordBotToken"`   // Discord bot token for alerts, empty is off
	DiscordChannelId string `json:"discordChannelId" form:"discordChannelId"` // Discord channel that receives alerts
	DiscordEvents    string `json:"discordEvents" form:"discordEvents"`       // Alerts sent to Discord

	TrafficAlertMB      int `json:"trafficAlertMB" form:"trafficAlertMB"`           // Alert when a client uses more than this many MB within the window, 0 is off
	TrafficAlertMinutes int `json:"trafficAlertMinutes" form:"trafficAlertMinutes"` // Length of the traffic alert window

	OutboundDownThreshold int `json:"outboundDownThreshold" form:"outboundDownThreshold"` // Failed probes in a row before an outbound down alert, 0 is off

	TgBotRestrictUnknown bool `json:"tgBotRestrictUnknown" form:"tgBotRestrictUnknown"` // Limit unknown Telegram accounts, ignore non-admins in groups

	TgBotInvite bool `json:"tgBotInvite" form:"tgBotInvite"` // Let clients link their Telegram account by invite link

	PanelOutbound string `json:"panelOutbound" form:"panelOutbound"` // Outbound or balancer tag for the panel's own requests, empty is direct

	// LDAP settings
	LdapEnable      bool   `json:"ldapEnable" form:"ldapEnable"`
	LdapHost        string `json:"ldapHost" form:"ldapHost"`
	LdapPort        int    `json:"ldapPort" form:"ldapPort"`
	LdapUseTLS      bool   `json:"ldapUseTLS" form:"ldapUseTLS"`
	LdapInsecureTLS bool   `json:"ldapInsecureTLS" form:"ldapInsecureTLS"`
	LdapBindDN      string `json:"ldapBindDN" form:"ldapBindDN"`
	LdapPassword    string `json:"ldapPassword" form:"ldapPassword"`
	LdapBaseDN      string `json:"ldapBaseDN" form:"ldapBaseDN"`
	LdapUserFilter  string `json:"ldapUserFilter" form:"ldapUserFilter"`
	LdapUserAttr    string `json:"ldapUserAttr" form:"ldapUserAttr"` // e.g., mail or uid
	LdapVlessField  string `json:"ldapVlessField" form:"ldapVlessField"`
	LdapSyncCron    string `json:"ldapSyncCron" form:"ldapSyncCron"`
	// Generic flag configuration
	LdapFlagField         string `json:"ldapFlagField" form:"ldapFlagField"`
	LdapTruthyValues      string `json:"ldapTruthyValues" form:"ldapTruthyValues"`
	LdapInvertFlag        bool   `json:"ldapInvertFlag" form:"ldapInvertFlag"`
	LdapInboundTags       string `json:"ldapInboundTags" form:"ldapInboundTags"`
	LdapAutoCreate        bool   `json:"ldapAutoCreate" form:"ldapAutoCreate"`
	LdapAutoDelete        bool   `json:"ldapAutoDelete" form:"ldapAutoDelete"`
	LdapDefaultTotalGB    int    `json:"ldapDefaultTotalGB" form:"ldapDefaultTotalGB"`
	LdapDefaultExpiryDays int    `json:"ldapDefaultExpiryDays" form:"ldapDefaultExpiryDays"`
	LdapDefaultLimitIP    int    `json:"ldapDefaultLimitIP" form:"ldapDefaultLimitIP"`
	// JSON subscription routing rules
}

// CheckValid validates all settings in the AllSetting struct, checking IP addresses, ports, SSL certificates, and other configuration values.
func (s *AllSetting) CheckValid() error {
	if s.WebListen != "" {
		ip := net.ParseIP(s.WebListen)
		if ip == nil {
			return common.NewError("web listen is not valid ip:", s.WebListen)
		}
	}

	if _, err := ParseIPList(s.IpLimitAllowlist); err != nil {
		return common.NewError("IP limit allowlist:", err)
	}

	if s.SubListen != "" {
		ip := net.ParseIP(s.SubListen)
		if ip == nil {
			return common.NewError("Sub listen is not valid ip:", s.SubListen)
		}
	}

	for _, proxy := range strings.Split(s.TrustedProxies, ",") {
		if proxy = strings.TrimSpace(proxy); proxy == "" {
			continue
		}
		if _, err := netip.ParsePrefix(proxy); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(proxy); err != nil {
			return common.NewError("trusted proxy is not an IP or CIDR:", proxy)
		}
	}

	if s.LoginMaxFailures < 0 || s.LoginMaxFailures > 1000 {
		return common.NewError("login attempt limit must be 0 to 1000:", s.LoginMaxFailures)
	}

	if s.WebHstsDays < 0 || s.WebHstsDays > 730 {
		return common.NewError("HSTS days must be 0 to 730:", s.WebHstsDays)
	}

	// below 16 a remote browser cannot load the panel next to its live connection
	if s.WebMaxConnsPerIP != 0 && (s.WebMaxConnsPerIP < 16 || s.WebMaxConnsPerIP > 10000) {
		return common.NewError("connections per address must be 0 or 16 to 10000:", s.WebMaxConnsPerIP)
	}

	if s.SubRateLimit < 0 || s.SubRateLimit > 100000 {
		return common.NewError("subscription request limit must be 0 to 100000:", s.SubRateLimit)
	}

	// only while reporting is on: an old stored value must not block every other save
	if uri := s.ExternalTrafficInformURI; s.ExternalTrafficInformEnable && uri != "" {
		if u, err := url.Parse(uri); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return common.NewError("external traffic report address must be an http or https URL:", uri)
		}
	}

	if s.ExternalTrafficInformEvery < 0 || s.ExternalTrafficInformEvery > 3600 {
		return common.NewError("external traffic report interval must be 0 to 3600 seconds:", s.ExternalTrafficInformEvery)
	}

	if s.PublicIpRefreshMinutes < 0 || s.PublicIpRefreshMinutes > 10080 {
		return common.NewError("public IP refresh interval must be 0 to 10080 minutes:", s.PublicIpRefreshMinutes)
	}

	for _, o := range []struct {
		value string
		v4    bool
	}{{s.PublicIpv4Override, true}, {s.PublicIpv6Override, false}} {
		value := strings.TrimSpace(o.value)
		if value == "" {
			continue
		}
		if ip, err := netip.ParseAddr(value); err != nil || ip.Zone() != "" || ip.Is4() != o.v4 || ip.Is4In6() {
			return common.NewError("public IP override is not a valid address of its family:", value)
		}
	}

	for _, id := range strings.Split(s.SubExcludeInbounds, ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if n, err := strconv.Atoi(id); err != nil || n <= 0 {
			return common.NewError("inbound ID left out of subscriptions is not a number:", id)
		}
	}

	if s.WebPort <= 0 || s.WebPort > math.MaxUint16 {
		return common.NewError("web port is not a valid port:", s.WebPort)
	}

	if s.SubPort <= 0 || s.SubPort > math.MaxUint16 {
		return common.NewError("Sub port is not a valid port:", s.SubPort)
	}

	if (s.SubPort == s.WebPort) && (s.WebListen == s.SubListen) {
		return common.NewError("Sub and Web could not use same ip:port, ", s.SubListen, ":", s.SubPort, " & ", s.WebListen, ":", s.WebPort)
	}

	if s.WebCertFile != "" || s.WebKeyFile != "" {
		_, err := tls.LoadX509KeyPair(s.WebCertFile, s.WebKeyFile)
		if err != nil {
			return common.NewErrorf("cert file <%v> or key file <%v> invalid: %v", s.WebCertFile, s.WebKeyFile, err)
		}
	}

	if s.SubCertFile != "" || s.SubKeyFile != "" {
		_, err := tls.LoadX509KeyPair(s.SubCertFile, s.SubKeyFile)
		if err != nil {
			return common.NewErrorf("cert file <%v> or key file <%v> invalid: %v", s.SubCertFile, s.SubKeyFile, err)
		}
	}

	if !strings.HasPrefix(s.WebBasePath, "/") {
		s.WebBasePath = "/" + s.WebBasePath
	}
	if !strings.HasSuffix(s.WebBasePath, "/") {
		s.WebBasePath += "/"
	}
	if !strings.HasPrefix(s.SubPath, "/") {
		s.SubPath = "/" + s.SubPath
	}
	if !strings.HasSuffix(s.SubPath, "/") {
		s.SubPath += "/"
	}

	if !strings.HasPrefix(s.SubJsonPath, "/") {
		s.SubJsonPath = "/" + s.SubJsonPath
	}
	if !strings.HasSuffix(s.SubJsonPath, "/") {
		s.SubJsonPath += "/"
	}

	if !strings.HasPrefix(s.SubClashPath, "/") {
		s.SubClashPath = "/" + s.SubClashPath
	}
	if !strings.HasSuffix(s.SubClashPath, "/") {
		s.SubClashPath += "/"
	}

	for _, pattern := range []string{s.SubClashUserAgentRegex, s.SubJsonUserAgentRegex} {
		if _, err := regexp.Compile(pattern); err != nil {
			return common.NewError("invalid User-Agent pattern:", err)
		}
	}

	if s.SmtpHost != "" {
		if s.SmtpPort <= 0 || s.SmtpPort > math.MaxUint16 {
			return common.NewError("SMTP port is not a valid port:", s.SmtpPort)
		}
		if s.SmtpTo != "" {
			if _, err := mail.ParseAddressList(s.SmtpTo); err != nil {
				return common.NewError("invalid SMTP recipients:", err)
			}
		}
	}

	if s.SubPageStyle != "" && s.SubPageStyle != "compact" && s.SubPageStyle != "ocean" {
		return common.NewError("invalid subscription page style")
	}
	if s.SubThemeDir != "" && !filepath.IsAbs(s.SubThemeDir) {
		return common.NewError("subscription theme directory must be an absolute path:", s.SubThemeDir)
	}

	if s.SubClashLegacyPath != "" {
		if !strings.HasPrefix(s.SubClashLegacyPath, "/") {
			s.SubClashLegacyPath = "/" + s.SubClashLegacyPath
		}
		if !strings.HasSuffix(s.SubClashLegacyPath, "/") {
			s.SubClashLegacyPath += "/"
		}
		if strings.ContainsAny(s.SubClashLegacyPath, ":*") || PathsOverlap(s.SubClashLegacyPath, "/assets/", s.SubPath, s.SubJsonPath, s.SubClashPath) {
			return common.NewError("legacy Clash path is invalid or overlaps another subscription path:", s.SubClashLegacyPath)
		}
	}

	if _, err := ParseSubProfiles(s.SubJsonProfiles); err != nil {
		return err
	}
	for name, value := range map[string]string{"subJsonFinalMask": s.SubJsonFinalMask, "subJsonDns": s.SubJsonDns, "subJsonBalancer": s.SubJsonBalancer} {
		var object map[string]any
		if value != "" && json.Unmarshal([]byte(value), &object) != nil {
			return common.NewError(name, "must be a JSON object")
		}
	}

	_, err := time.LoadLocation(s.TimeLocation)
	if err != nil {
		return common.NewError("time location not exist:", s.TimeLocation)
	}

	return nil
}

// PathsOverlap reports whether path equals, contains or lies under one of others.
// Both sides must start and end with "/"; the router cannot hold two such routes.
func PathsOverlap(path string, others ...string) bool {
	for _, other := range others {
		if other != "" && (strings.HasPrefix(path, other) || strings.HasPrefix(other, path)) {
			return true
		}
	}
	return false
}

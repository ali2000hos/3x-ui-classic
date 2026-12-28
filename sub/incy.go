package sub

import (
	"encoding/base64"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// INCY clients identify themselves as INCY/<version>/<platform>.
var incyAgent = regexp.MustCompile(`(?i)\bincy\b`)

// the app-management headers of https://docs.incy.cc/en/app-management/ (upstream 71e38367)
var incyHeaderNames = []string{
	"Profile-Description", "Sort-Order", "Support-Email", "Announce-Url", "Premium-Url",
	"Banner-Text", "Banner-Button-Text", "Banner-Button-Url", "Banner-Bg-Color", "Banner-Button-Color",
	"Hide-Url", "Hide-Check", "No-Limit-Enabled",
	"Per-App-Proxy-Enable", "Per-App-Proxy-Mode", "Per-App-Proxy-List",
	"Fragmentation-Enable", "Fragmentation-Length", "Fragmentation-Interval", "Fragmentation-Packets",
	"Noises-Enable", "Noises-Type", "Noises-Packet", "Noises-Delay",
	"Server-Address-Resolve-Enable", "Server-Address-Resolve-Dns-Domain", "Server-Address-Resolve-Dns-Ip",
}

// Happ clients identify themselves as Happ/<version>.
var happAgent = regexp.MustCompile(`(?i)\bhapp\b`)

// the Happ headers upstream 3.x sends (its happ.go), beyond the ones the panel has settings for
var happHeaderNames = []string{
	"ProviderID", "New-Url", "Fallback-Url",
	"Sub-Info-Color", "Sub-Info-Text", "Sub-Info-Button-Text", "Sub-Info-Button-Link",
	"Sub-Expire", "Sub-Expire-Button-Link", "Notification-Subs-Expire",
	"No-Limit-Enabled", "Subscription-Always-Hwid-Enable",
	"Tun-Mode", "Tun-Type", "Exclude-Routes", "Exclude-Apns-Enable", "Color-Profile", "Ping-Type",
	"Subscription-Autoconnect", "Subscription-Autoconnect-Type",
	"Socks-Auth-Mode", "Http-Auth-Mode", "Per-App-Proxy-Mode", "Per-App-Proxy-List",
}

// setAppHeaders sets the admin's "Name: value" lines, ignoring names the app does not
// define. encode writes non-ASCII text as base64, as Incy requires.
func setAppHeaders(h http.Header, known []string, lines string, encode bool) {
	for line := range strings.Lines(lines) {
		name, value, _ := strings.Cut(line, ":")
		i := slices.IndexFunc(known, func(header string) bool {
			return strings.EqualFold(header, strings.TrimSpace(name))
		})
		value = strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, value))
		if i < 0 || value == "" {
			continue
		}
		if encode && strings.IndexFunc(value, func(r rune) bool { return r > 0x7e }) >= 0 {
			value = "base64:" + base64.StdEncoding.EncodeToString([]byte(value))
		}
		h.Set(known[i], value)
	}
}

func setIncyHeaders(h http.Header, lines string) { setAppHeaders(h, incyHeaderNames, lines, true) }

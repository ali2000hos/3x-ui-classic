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

// setIncyHeaders sets the admin's "Name: value" lines, ignoring names Incy does not
// define. Non-ASCII text goes as base64, as Incy requires.
func setIncyHeaders(h http.Header, lines string) {
	for line := range strings.Lines(lines) {
		name, value, _ := strings.Cut(line, ":")
		i := slices.IndexFunc(incyHeaderNames, func(known string) bool {
			return strings.EqualFold(known, strings.TrimSpace(name))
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
		if strings.IndexFunc(value, func(r rune) bool { return r > 0x7e }) >= 0 {
			value = "base64:" + base64.StdEncoding.EncodeToString([]byte(value))
		}
		h.Set(incyHeaderNames[i], value)
	}
}

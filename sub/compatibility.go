package sub

import (
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"strings"
	"sync/atomic"
)

func (p *subProfile) omit(protocol string, index int, reason string) {
	if p != nil && p.report != nil {
		p.report(protocol, index, reason)
	}
}

// Keep diagnostics independent of names, addresses, client IDs and parser errors.
func reportItem(dst *strings.Builder, format, protocol string, index int, reason string) {
	switch protocol {
	case "vless", "vmess", "shadowsocks", "trojan", "hysteria", "hysteria2", "tuic", "wireguard", "amneziawg", "socks", "http", "mtproto", "trusttunnel", "mieru", "sing-box", "anytls", "snell", "naive", "shadowtls", "socks5", "masque", "urltest", "warp", "wow", "warp-pro", "external":
	default:
		protocol = "other"
	}
	fmt.Fprintf(dst, "%s / %s #%d: %s\n", format, protocol, index, reason)
}

func (a *SUBController) selectedProfile(name string) *subProfile {
	for _, p := range a.subJsonService.profiles {
		if name != "" && p.Name == name {
			return &p
		}
	}
	return nil
}

var activeSubscriptions atomic.Pointer[SUBController]

func init() {
	controller.ClientCompatibility = func(owner int, email, name string) string {
		a := activeSubscriptions.Load()
		if a == nil {
			return ""
		}
		_, client, err := (&service.InboundService{}).GetClientByEmail(email)
		if err != nil || client == nil || client.SubID == "" {
			return ""
		}
		p := a.selectedProfile(name)
		if name != "" && p == nil {
			return ""
		}
		ins, err := a.subService.exportInbounds(client.SubID, p)
		if err != nil || len(ins) == 0 {
			return ""
		}
		for _, in := range ins {
			if in.UserId != owner {
				return ""
			}
		}
		// A preview never issues a subscriber credential.
		if p != nil && p.PrivateDoH {
			p.RemoteDNS = "https://resolver.example/dns-query"
		}
		_, _, report := a.buildExport("report", client.SubID, "example.org", "", p, ins)
		return report
	}
}

// Never send arbitrary decoder, transport or database errors to clients.
func exportReason(err error) string {
	if err != nil {
		switch err.Error() {
		case "conflicting Xray listener ports",
			"conflicting sing-box listener ports",
			"conflicting Mihomo listener ports",
			"Mihomo does not implement profile fragmentation",
			"Mihomo supports manual, leastPing or roundRobin without weights",
			"WireGuard configuration cannot carry reserved bytes",
			"ambiguous chain first hop",
			"chain requires a first hop and a destination",
			"chain requires one first hop and at least one exit",
			"chain requires one supported first hop",
			"combined IP and domain rules require Xray",
			"conflicting rule provider",
			"custom groups conflict with chain",
			"custom proxy-groups conflict with automatic selection",
			"invalid IP rule",
			"invalid chain exit",
			"invalid domain expression",
			"invalid geoip label",
			"invalid geosite label",
			"invalid or duplicate WARP assignment",
			"missing chain exit",
			"missing distinct WARP peer assignment",
			"native Xray DNS requires Xray",
			"no compatible sing-box endpoints",
			"profile conflicts with existing dialerProxy",
			"sing-box does not support WARP Pro noise",
			"sing-box supports manual selection and leastPing without weights",
			"standalone profiles cannot represent this transport",
			"unsafe domain expression",
			"unsupported domain rule",
			"unsupported sing-box chain entry":
			return err.Error()
		}
	}
	return "no compatible active entries"
}

package sub

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

func validLinkPort(port string) bool {
	n, e := strconv.ParseUint(port, 10, 16)
	return e == nil && n > 0
}
func validGeneratedLink(link string) bool {
	if link == "" || strings.ContainsAny(link, "\x00\r\n\t") {
		return false
	}
	if body, ok := strings.CutPrefix(link, "tt://?"); ok {
		raw, valid := decodeAnyBase64(body)
		return valid && len(raw) > 8
	}
	if body, ok := strings.CutPrefix(link, "vmess://"); ok {
		b, valid := decodeAnyBase64(body)
		var v struct {
			Add, ID string
			Port    json.Number
		}
		return valid && json.Unmarshal(b, &v) == nil && strings.TrimSpace(v.Add) != "" && strings.TrimSpace(v.ID) != "" && validLinkPort(v.Port.String())
	}
	if body, ok := strings.CutPrefix(link, "vpn://"); ok {
		raw, valid := decodeAnyBase64(strings.SplitN(body, "#", 2)[0])
		return valid && strings.Contains(string(raw), "[Interface]") && strings.Contains(string(raw), "[Peer]")
	}
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	if u.Scheme == "mierus" {
		if u.User == nil || u.User.Username() == "" || u.Port() != "" || q.Get("profile") == "" || len(q["port"]) != 1 || len(q["protocol"]) != 1 {
			return false
		}
		pass, _ := u.User.Password()
		return pass != "" && validLinkPort(q.Get("port")) && (q.Get("protocol") == "TCP" || q.Get("protocol") == "UDP")
	}
	if u.Scheme == "tg" {
		return u.Host == "proxy" && q.Get("server") != "" && validLinkPort(q.Get("port")) && q.Get("secret") != ""
	}
	if !validLinkPort(u.Port()) {
		return false
	}
	switch u.Scheme {
	case "masque":
		return u.RawQuery != ""
	case "hysteria", "hysteria2": // the password may start with ":", and version 1 links carry it in the query
		return u.User != nil && u.User.String() != "" || u.Scheme == "hysteria" && q.Get("auth") != ""
	case "vless", "trojan", "ss", "hy2", "wireguard", "tuic", "anytls", "socks5", "naive+https":
		return u.User != nil && strings.TrimSpace(u.User.Username()) != ""
	}
	return false
}
func checkedLinks(text string) string {
	var good []string
	for _, link := range strings.Split(text, "\n") {
		if validGeneratedLink(link) {
			good = append(good, link)
		}
	}
	return strings.Join(good, "\n")
}

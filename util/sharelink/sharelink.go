// Package sharelink turns a share link into an Xray outbound, the Go twin of
// Outbound.fromLink in web/assets/js/model/outbound.js. testdata holds what both must give.
package sharelink

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxLink = 64 << 10 // a REALITY pqv is about 2600 characters, extra and fm a few thousand
	maxName = 256
)

type object = map[string]any

// Outbound returns the outbound without a tag, and the name the link carries.
// The link is untrusted: no error repeats any of it but the scheme.
func Outbound(link string) (map[string]any, string, error) {
	link = strings.TrimSpace(link)
	if len(link) > maxLink {
		return nil, "", errors.New("link is too long")
	}
	if !utf8.ValidString(link) || hasControl(link) {
		return nil, "", errors.New("link holds control characters or invalid UTF-8")
	}
	scheme, rest, found := strings.Cut(link, "://")
	if !found {
		return nil, "", errors.New("not a share link")
	}
	var out object
	var name string
	var err error
	switch scheme = strings.ToLower(scheme); scheme {
	case "vmess":
		out, name, err = vmess(rest)
	case "vless", "trojan", "ss":
		out, name, err = paramLink(scheme, rest)
	case "hysteria", "hysteria2", "hy2":
		out, name, err = hysteria(rest)
	case "socks", "socks5", "http":
		out, name, err = proxy(scheme, rest)
	case "masque":
		out, name, err = masque(rest)
	default:
		return nil, "", fmt.Errorf("unsupported link scheme %q", cut(scheme, 32))
	}
	if err != nil {
		return nil, "", fmt.Errorf("%s link: %w", scheme, err)
	}
	// one round trip leaves only the types encoding/json gives, for check and for the caller
	raw, err := json.Marshal(out)
	if err == nil {
		out = nil
		err = json.Unmarshal(raw, &out)
	}
	if err == nil && hasControl(name) {
		err = errors.New("control characters in the name")
	}
	if err == nil {
		err = check(out, false)
	}
	if err != nil {
		return nil, "", fmt.Errorf("%s link: %w", scheme, err)
	}
	return out, cut(name, maxName), nil
}

// Keys the core would act on locally: write TLS keys to a file, read certificate files,
// run a script or a formula, or dial through another outbound or interface. A remote server
// has no business there.
var banned = []string{"masterKeyLog", "certificates", "sockopt", "echSockopt", "script", "transform"}

// check walks the result. Finalmask packets may hold CR LF; nothing else may.
func check(value any, mask bool) error {
	switch v := value.(type) {
	case string:
		if !mask && hasControl(v) {
			return errors.New("control characters in a value")
		}
		if strings.HasPrefix(v, "env:") { // the core would put a variable of this server there
			return errors.New("environment variables are not accepted from a link")
		}
	case []any:
		for _, item := range v {
			if err := check(item, mask); err != nil {
				return err
			}
		}
	case object:
		for key, item := range v {
			// the core matches names without case, so does this
			if slices.ContainsFunc(banned, func(b string) bool { return strings.EqualFold(b, key) }) {
				return fmt.Errorf("setting %q is not accepted from a link", key)
			}
			if hasControl(key) {
				return errors.New("control characters in a name")
			}
			if err := checkSetting(strings.ToLower(key), item); err != nil {
				return err
			}
			if err := check(item, mask || key == "finalmask"); err != nil {
				return err
			}
		}
	}
	return nil
}

func hasControl(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// parts splits what follows "://" by hand: url.Parse refuses the "/" of standard base64
// and other things that links carry in front of "@".
type parts struct {
	user, hostport, path, query, fragment string
}

func split(rest string) (p parts) {
	rest, p.fragment, _ = strings.Cut(rest, "#")
	rest, p.query, _ = strings.Cut(rest, "?")
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		p.user, rest = rest[:at], rest[at+1:]
	}
	p.hostport = rest
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		p.hostport, p.path = rest[:slash], rest[slash:]
	}
	return p
}

// decode is decodeURIComponent, keeping a text with a bare "%" as it is.
func decode(s string) string {
	if out, err := url.PathUnescape(s); err == nil {
		return out
	}
	return s
}

// query reads parameters as URLSearchParams does: "+" is a space, the first one wins.
func query(s string) map[string]string {
	unescape := func(v string) string {
		if out, err := url.QueryUnescape(v); err == nil {
			return out
		}
		return strings.ReplaceAll(v, "+", " ")
	}
	q := map[string]string{}
	for _, pair := range strings.Split(s, "&") {
		key, value, _ := strings.Cut(pair, "=")
		if key = unescape(key); key != "" {
			if _, seen := q[key]; !seen {
				q[key] = unescape(value)
			}
		}
	}
	return q
}

// or is the JavaScript "??": the default applies only when the parameter is absent.
func or(q map[string]string, key, def string) string {
	if v, ok := q[key]; ok {
		return v
	}
	return def
}

func checkHost(host string) error {
	bare, open := strings.CutPrefix(host, "[")
	if open {
		var closed bool
		if bare, closed = strings.CutSuffix(bare, "]"); !closed {
			return errors.New("bad host")
		}
	}
	if open || strings.Contains(bare, ":") {
		if _, err := netip.ParseAddr(bare); err != nil {
			return errors.New("bad IPv6 address")
		}
		return nil
	}
	if bare == "" {
		return errors.New("empty host")
	}
	if len(bare) > 253 || strings.ContainsAny(bare, "/\\?#@%[]<>\"'") || strings.ContainsFunc(bare, unicode.IsSpace) {
		return errors.New("bad host")
	}
	return nil
}

func checkPort(s string) (int, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, errors.New("port must be 1-65535")
	}
	return int(n), nil
}

// hostPort keeps the brackets of an IPv6 address, as the JavaScript does; the core reads them.
func hostPort(s string) (string, int, error) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, errors.New("no port")
	}
	host := s[:i]
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "", 0, errors.New("IPv6 address without brackets")
	}
	if err := checkHost(host); err != nil {
		return "", 0, err
	}
	port, err := checkPort(s[i+1:])
	return host, port, err
}

// unbase64 takes standard and URL-safe base64, padded or not.
func unbase64(s string) (string, error) {
	s = strings.NewReplacer("-", "+", "_", "/", " ", "", "=", "").Replace(s)
	out, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil || !utf8.Valid(out) {
		return "", errors.New("bad base64")
	}
	return string(out), nil
}

func outbound(protocol string, settings, stream object) object {
	out := object{"protocol": protocol, "settings": settings}
	if stream != nil {
		out["streamSettings"] = stream
	}
	return out
}

func paramLink(scheme, rest string) (object, string, error) {
	p := split(rest)
	if p.user == "" && scheme == "ss" {
		// the old form: base64 of method:password@host:port
		body, err := unbase64(strings.TrimSuffix(p.hostport+p.path, "/"))
		at := strings.LastIndexByte(body, '@')
		if err != nil || at < 0 {
			return nil, "", errors.New("no user info")
		}
		p.user, p.hostport = url.PathEscape(body[:at]), body[at+1:]
	}
	if p.user == "" {
		return nil, "", errors.New("no user info")
	}
	host, port, err := hostPort(p.hostport)
	if err != nil {
		return nil, "", err
	}
	q := query(p.query)
	stream, err := paramStream(q)
	if err != nil {
		return nil, "", err
	}

	var protocol string
	var settings object
	switch scheme {
	case "vless":
		protocol = "vless"
		encryption := q["encryption"]
		if encryption == "" {
			encryption = "none" // the core refuses an empty one
		}
		settings = object{"address": host, "port": port, "id": decode(p.user), "flow": q["flow"], "encryption": encryption}
		if q["flow"] != "" {
			settings["testseed"] = []int{900, 500, 900, 256}
		}
	case "trojan":
		protocol = "trojan"
		settings = object{"servers": []any{object{"address": host, "port": port, "password": decode(p.user)}}}
	case "ss":
		protocol = "shadowsocks"
		if q["plugin"] != "" {
			return nil, "", errors.New("plugins are not supported")
		}
		method, password, err := ssUser(p.user)
		if err != nil {
			return nil, "", err
		}
		settings = object{"servers": []any{object{"address": host, "port": port, "password": password, "method": method, "uot": true}}}
	}

	name := decode(p.fragment)
	if name == "" {
		name = fmt.Sprintf("out-%s-%d", protocol, port)
	}
	return outbound(protocol, settings, stream), name, nil
}

// ssUser reads SIP002 user info: base64 of method:password, or the two percent encoded,
// which SIP022 asks of the 2022 ciphers.
func ssUser(user string) (method, password string, err error) {
	method, password, plain := strings.Cut(user, ":")
	if plain {
		method, password = decode(method), decode(password)
	} else {
		text, err := unbase64(decode(user))
		if err != nil {
			return "", "", err
		}
		method, password, _ = strings.Cut(text, ":")
	}
	if method == "" || password == "" {
		return "", "", errors.New("no method or password")
	}
	return method, password, nil
}

// SOCKS and HTTP proxy links may carry a base64 encoded user and password.
func proxy(scheme, rest string) (object, string, error) {
	p := split(rest)
	if p.query != "" || (p.path != "" && p.path != "/") {
		return nil, "", errors.New("not a proxy link")
	}
	host, port, err := hostPort(p.hostport)
	if err != nil {
		return nil, "", err
	}
	user, pass, both := strings.Cut(p.user, ":")
	if p.user != "" && !both {
		if text, err := unbase64(p.user); err == nil && !hasControl(text) {
			user, pass, _ = strings.Cut(text, ":")
		} // else a bare user name
	}
	protocol := "socks"
	if scheme == "http" {
		protocol = "http"
	}
	users := []any{}
	if user = decode(user); user != "" {
		users = append(users, object{"user": user, "pass": decode(pass)})
	}
	name := decode(p.fragment)
	if name == "" {
		name = fmt.Sprintf("out-%s-%d", protocol, port)
	}
	address := strings.Trim(host, "[]")
	return outbound(protocol, object{"servers": []any{object{"address": address, "port": port, "users": users}}}, nil), name, nil
}

func masque(rest string) (object, string, error) {
	p := split(rest)
	user, password, _ := strings.Cut(p.user, ":")
	if password != "" {
		return nil, "", errors.New("a password is not used")
	}
	hostport := p.hostport
	if !strings.Contains(hostport[strings.LastIndexByte(hostport, ']')+1:], ":") {
		hostport += ":443"
	}
	host, port, err := hostPort(hostport)
	if err != nil {
		return nil, "", err
	}
	q := query(strings.ReplaceAll(p.query, "+", "%2B"))
	list := func(key string) []string {
		out := []string{}
		for _, s := range strings.Split(q[key], ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	options := object{"path": q["path"], "host": q["host"]}
	if raw, ok := q["headers"]; ok {
		var headers map[string]string
		if json.Unmarshal([]byte(raw), &headers) != nil || headers == nil {
			return nil, "", errors.New("headers must be an object of strings")
		}
		options["headers"] = headers
	}
	if _, warp := q["publickey"]; warp || user != "" {
		if user == "" || q["publickey"] == "" {
			return nil, "", errors.New("WARP needs both keys")
		}
		address := list("address")
		if len(address) == 0 {
			address = []string{"172.16.0.2/32"}
		}
		options["warp"] = object{"privateKey": decode(user), "publicKey": q["publickey"], "address": address}
	}
	alpn := "h3"
	if q["alpn"] == "h2" {
		alpn = "h2"
	}
	tls := tlsSettings(q["sni"], []string{alpn}, q["fp"], q["ech"], q["vcn"], q["pcs"], q["cs"])
	name := decode(p.fragment)
	if name == "" {
		name = "out-masque"
	}
	settings := object{"address": strings.Trim(host, "[]"), "port": port, "remoteDNS": list("dns")}
	return outbound("masque", settings, object{"network": "masque", "security": "tls", "tlsSettings": tls, "masqueSettings": options}), name, nil
}

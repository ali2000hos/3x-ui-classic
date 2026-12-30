package sub

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	yaml "github.com/goccy/go-yaml"
	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

func init() {
	controller.ImportSingOutbounds = importSingOutbounds
	coremgr.ProviderLinks = importSingOutbounds
	coremgr.ProviderFeed = subscriptionServers
	controller.ExportSingLinks = exportSingLinks
}

// Only public connection coordinates leave the server during preview.
// Select by coordinates so a reordered feed cannot change a pinned destination.
func subscriptionServers(address, selected string) ([]string, string, error) {
	text, err := providerSubscription(address)
	if err != nil {
		return nil, "", err
	}
	return selectSubscriptionServers(text, selected)
}

func selectSubscriptionServers(text, selected string) ([]string, string, error) {
	seen := map[string]bool{}
	var servers, links []string
	for line := range strings.SplitSeq(text, "\n") {
		link := strings.TrimSpace(line)
		if link == "" || strings.HasPrefix(link, "#") {
			continue
		}
		scheme, _, _ := strings.Cut(link, "://")
		if scheme != "vmess" && scheme != "vless" && scheme != "trojan" && scheme != "ss" || !validGeneratedLink(link) {
			return nil, "", errBadImport
		}
		node := importShare(link)
		if node == nil || !safeSingNode(node) {
			return nil, "", errBadImport
		}
		host, _ := node["server"].(string)
		if strings.ContainsAny(host, "@/?#\\") {
			return nil, "", errBadImport
		}
		label := fmt.Sprintf("%s · %s:%d", scheme, host, importPort(node["server_port"]))
		if !seen[label] {
			if len(seen) >= 512 {
				return nil, "", errBadImport
			}
			servers = append(servers, label)
			seen[label] = true
		}
		if selected == "" || label == selected {
			links = append(links, link)
		}
	}
	if len(links) == 0 {
		return nil, "", errors.New("selected server unavailable, refresh the subscription")
	}
	return servers, strings.Join(links, "\n"), nil
}

var errBadImport = errors.New("invalid or unsupported outbound source, use independent proxies with verified TLS")

// A preview never follows links embedded inside a document or applies remote routing.
func importSingOutbounds(source string) (string, error) {
	source = strings.TrimSpace(source)
	if source == "" || len(source) > externalMaxBody {
		return "", errBadImport
	}
	if strings.HasPrefix(source, "https://") {
		u, e := url.Parse(source)
		if e != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(source) > 8192 {
			return "", errBadImport
		}
		body, e := fetchExternalBody(source, externalUserAgent)
		if e != nil {
			return "", errors.New("subscription fetch refused or unavailable")
		}
		source = strings.TrimSpace(string(body))
	}
	if !strings.Contains(source, "://") {
		if raw, ok := decodeAnyBase64(strings.Join(strings.Fields(source), "")); ok {
			source = strings.TrimSpace(string(raw))
		}
	}
	var rows []any
	seen := map[string]bool{}
	position := 0
	add := func(node map[string]any) error {
		position++
		if node == nil {
			return fmt.Errorf("proxy %d: unsupported protocol, transport or TLS options", position)
		}
		if node["detour"] != nil {
			return fmt.Errorf("proxy %d: a detour requires its original chain", position)
		}
		if !safeSingNode(node) {
			return fmt.Errorf("proxy %d: %w", position, errBadImport)
		}
		delete(node, "tag")
		b, e := json.Marshal(node)
		if e != nil {
			return errBadImport
		}
		if seen[string(b)] {
			return nil
		}
		if len(rows) >= 512 {
			return errors.New("at most 512 distinct outbound proxies")
		}
		seen[string(b)] = true
		node["tag"] = fmt.Sprintf("import-%d", len(rows)+1)
		rows = append(rows, node)
		return nil
	}
	var objects []any
	switch {
	case strings.HasPrefix(source, "{"), strings.HasPrefix(source, "["):
		var obj any
		if json.Unmarshal([]byte(source), &obj) != nil {
			return "", errBadImport
		}
		if document, ok := obj.(map[string]any); ok && document["proxies"] != nil {
			proxies, ok := document["proxies"].([]any)
			if !ok {
				return "", errBadImport
			}
			for _, proxy := range proxies {
				row, _ := proxy.(map[string]any)
				if e := add(importClash(row)); e != nil {
					return "", e
				}
			}
		} else if list, ok := obj.([]any); ok {
			objects = list
		} else {
			objects = []any{obj}
		}
	case strings.Contains(source, "proxies:"):
		// A subscription preview needs data only. Reject YAML alias expansion.
		if strings.Contains(source, "&") && strings.Contains(source, "*") {
			return "", errBadImport
		}
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if yaml.Unmarshal([]byte(source), &doc) != nil {
			return "", errBadImport
		}
		for _, proxy := range doc.Proxies {
			if e := add(importClash(proxy)); e != nil {
				return "", e
			}
		}
	default:
		// Fail the entire draft on an unrepresentable proxy, including mixed lists.
		for i, line := range strings.Split(source, "\n") {
			link := strings.TrimSpace(line)
			if link == "" || strings.HasPrefix(link, "#") || strings.HasPrefix(link, "happ://") {
				continue
			}
			if !service.IsShareLink(link) || !strings.HasPrefix(link, "socks://") && !validGeneratedLink(link) {
				return "", fmt.Errorf("line %d: unsupported or malformed share link", i+1)
			}
			if e := add(importShare(link)); e != nil {
				return "", e
			}
		}
	}
	for _, raw := range objects {
		obj, _ := raw.(map[string]any)
		if text, ok := raw.(string); ok {
			if e := add(importShare(text)); e != nil {
				return "", e
			}
			continue
		}
		if links, ok := obj["links"].([]any); ok {
			for _, v := range links {
				text, _ := v.(string)
				if e := add(importShare(text)); e != nil {
					return "", e
				}
			}
			continue
		}
		outbounds, ok := obj["outbounds"].([]any)
		if !ok {
			outbounds = []any{raw}
		}
		for _, item := range outbounds {
			node, _ := item.(map[string]any)
			if protocol, _ := node["protocol"].(string); protocol != "" {
				switch protocol {
				case "freedom", "blackhole", "dns":
					continue
				}
				node = importXray(node, protocol)
			} else {
				switch node["type"] {
				case "selector", "urltest", "direct", "block":
					continue
				}
			}
			if e := add(node); e != nil {
				return "", e
			}
		}
	}
	if len(rows) == 0 || service.ValidateSingOutbounds(rows) != nil {
		return "", errBadImport
	}
	b, e := json.MarshalIndent(rows, "", "  ")
	if e != nil || len(b) > externalMaxBody {
		return "", errBadImport
	}
	return string(b), nil
}

func importPort(v any) int {
	p, _ := strconv.Atoi(fmt.Sprint(v))
	return p
}

// Restrict imports to independent endpoints. Do not copy filesystem, dialer,
// plugin, listener or routing options into the administrator's draft.
func safeSingNode(n map[string]any) bool {
	host, _ := n["server"].(string)
	port := importPort(n["server_port"])
	if !entity.ValidDNSName(host) && net.ParseIP(host) == nil || port <= 0 || port > 65535 {
		return false
	}
	n["server_port"] = port
	for k := range n {
		switch k {
		case "type", "tag", "server", "server_port", "username", "password", "uuid", "security", "flow", "method", "tls", "transport", "obfs", "udp_relay_mode", "congestion_control", "network", "packet_encoding", "alter_id", "auth_str", "up_mbps", "down_mbps", "version", "psk", "userkey", "mode", "obfs_mode", "quic":
		default:
			return false
		}
	}
	kind, _ := n["type"].(string)
	pass, _ := n["password"].(string)
	id, _ := n["uuid"].(string)
	switch kind {
	case "vless", "vmess", "tuic":
		if uuid.Validate(id) != nil || kind == "tuic" && pass == "" {
			return false
		}
	case "shadowsocks", "trojan", "hysteria2", "anytls", "naive":
		if pass == "" {
			return false
		}
	case "hysteria":
		if firstString(n["auth_str"]) == "" || importPort(n["up_mbps"]) <= 0 || importPort(n["down_mbps"]) <= 0 {
			return false
		}
	case "shadowtls":
		if importPort(n["version"]) != 3 || pass == "" {
			return false
		}
	case "snell":
		if importPort(n["version"]) != 4 && importPort(n["version"]) != 6 || firstString(n["psk"]) == "" {
			return false
		}
	case "socks", "http":
	default:
		return false
	}
	tls, ok := n["tls"].(map[string]any)
	if !ok && n["tls"] != nil {
		return false
	}
	if kind == "shadowsocks" && (n["method"] == nil || n["method"] == "") {
		return false
	}
	if _, present := n["transport"]; present {
		opts, ok := n["transport"].(map[string]any)
		if !ok {
			return false
		}
		switch opts["type"] {
		case "ws", "http", "httpupgrade", "grpc":
		default:
			return false
		}
	}
	if tls["insecure"] != nil && tls["insecure"] != false {
		return false
	}
	if (kind == "shadowtls" || kind == "hysteria" || kind == "anytls" || kind == "hysteria2" || kind == "tuic" || kind == "naive") && tls["enabled"] != true {
		return false
	}
	for k := range tls {
		switch k {
		case "enabled", "server_name", "insecure", "alpn", "reality", "utls", "ech", "record_fragment":
		default:
			return false
		}
	}
	for _, key := range []string{"utls", "reality", "ech"} {
		if tls[key] == nil {
			continue
		}
		options, ok := tls[key].(map[string]any)
		if !ok {
			return false
		}
		for k := range options {
			if k == "enabled" || key == "utls" && k == "fingerprint" || key == "reality" && (k == "public_key" || k == "short_id") || key == "ech" && (k == "config" || k == "query_server_name") {
				continue
			}
			return false
		}
		if key == "ech" && options["config"] != nil {
			block, rest := pem.Decode([]byte(firstString(options["config"])))
			if block == nil || block.Type != "ECH CONFIGS" || len(rest) > 0 || !service.ValidClientECH(base64.StdEncoding.EncodeToString(block.Bytes), "") {
				return false
			}
		}
	}
	return true
}

func importClash(m map[string]any) map[string]any {
	if m == nil || m["type"] == "snell" || m["type"] == "shadowtls" || m["dialer-proxy"] != nil || m["skip-cert-verify"] == true || m["type"] == "wireguard" {
		return nil
	}
	m["port"] = importPort(m["port"])
	if m["network"] == nil {
		m["network"] = "tcp"
	}
	return singNode(m)
}

func importShare(text string) map[string]any {
	if !service.IsShareLink(text) {
		return nil
	}
	if payload, ok := strings.CutPrefix(text, "vmess://"); ok {
		b, ok := decodeAnyBase64(payload)
		var v struct {
			Add, ID, Net, TLS, SNI, FP, Scy, Host, Path, ALPN, ECH, Type string
			Port                                                         json.Number
		}
		if !ok || json.Unmarshal(b, &v) != nil {
			return nil
		}
		if v.Scy == "" {
			v.Scy = "auto"
		}
		m := map[string]any{"type": "vmess", "server": v.Add, "port": v.Port, "uuid": v.ID, "cipher": v.Scy}
		q := url.Values{"type": {v.Net}, "security": {v.TLS}, "sni": {v.SNI}, "fp": {v.FP}, "host": {v.Host}, "path": {v.Path}, "serviceName": {v.Path}, "alpn": {v.ALPN}, "headerType": {v.Type}}
		q.Set("ech", v.ECH)
		return importTransport(m, q)
	}
	u, e := url.Parse(text)
	if e != nil || u.User == nil && u.Scheme != "hysteria" || !validLinkPort(u.Port()) {
		return nil
	}
	q, e := url.ParseQuery(u.RawQuery)
	for _, key := range []string{"insecure", "allowInsecure", "skip-cert-verify"} {
		for _, v := range q[key] {
			if v != "" && v != "0" && v != "false" {
				return nil
			}
		}
	}
	if e != nil || q.Get("plugin") != "" || !service.ValidClientECH(q.Get("ech"), q.Get("sni")) || strings.Contains(q.Get("ech"), "://") || q.Get("pqv") != "" || q.Get("encryption") != "" && q.Get("encryption") != "none" {
		return nil
	}
	m := map[string]any{"type": u.Scheme, "server": u.Hostname(), "port": u.Port()}
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	switch u.Scheme {
	case "ss":
		if !hasPass {
			data, ok := decodeAnyBase64(user)
			if !ok {
				return nil
			}
			user, pass, hasPass = strings.Cut(string(data), ":")
		}
		if !hasPass || user == "" {
			return nil
		}
		m["cipher"], m["password"] = user, pass
	case "vless":
		m["uuid"], m["flow"] = user, q.Get("flow")
	case "trojan":
		m["password"] = user
		if q.Get("security") == "" {
			q.Set("security", "tls")
		}
	case "tuic":
		m["uuid"], m["password"] = user, pass
		m["udp-relay-mode"], m["congestion-controller"] = q.Get("udp_relay_mode"), q.Get("congestion_control")
	case "hy2", "hysteria2":
		if hasPass { // Hysteria2 takes the whole of user:password
			user += ":" + pass
		}
		m["type"], m["password"] = "hysteria2", user
		if q.Get("obfs") != "" {
			m["obfs"], m["obfs-password"] = q.Get("obfs"), q.Get("obfs-password")
		}
	case "hysteria":
		if p := q.Get("protocol"); p != "" && p != "udp" {
			return nil
		}
		// This panel used to put the password before "@", the SNI in sni and the obfs password in obfs.
		if user == "" {
			user = q.Get("auth")
		}
		if q.Get("peer") != "" {
			q.Set("sni", q.Get("peer"))
		}
		obfs := q.Get("obfs")
		if obfs == "xplus" {
			if obfs = q.Get("obfsParam"); obfs == "" {
				return nil
			}
		}
		m["auth-str"], m["up"], m["down"] = user, q.Get("upmbps"), q.Get("downmbps")
		if obfs != "" {
			m["obfs"] = obfs
		}
	case "socks5", "socks":
		if !hasPass || user == "" || pass == "" || q.Get("security") != "" || q.Get("ech") != "" {
			return nil
		}
		return map[string]any{"type": "socks", "server": u.Hostname(), "server_port": importPort(u.Port()), "username": user, "password": pass}
	case "anytls", "naive+https":
		m["server_port"] = importPort(u.Port())
		delete(m, "port")
		tls := map[string]any{"enabled": true}
		if v := q.Get("sni"); v != "" {
			tls["server_name"] = v
		}
		if q.Get("alpn") != "" {
			tls["alpn"] = strings.Split(q.Get("alpn"), ",")
		}
		if val := q.Get("ech"); val != "" {
			data, _ := base64.StdEncoding.DecodeString(val)
			tls["ech"] = map[string]any{"enabled": true, "config": []string{string(pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: data}))}}
		}
		m["tls"] = tls
		if u.Scheme == "anytls" {
			m["password"] = user
		} else {
			m["type"], m["username"], m["password"] = "naive", user, pass
		}
		return m
	default:
		return nil
	}
	return importTransport(m, q)
}

func importTransport(m map[string]any, q url.Values) map[string]any {
	security := q.Get("security")
	if security != "" && security != "none" && security != "tls" && security != "reality" {
		return nil
	}
	opts := map[string]any{"host": q.Get("host"), "path": q.Get("path"), "serviceName": q.Get("serviceName")}
	transport := q.Get("type")
	if header := q.Get("headerType"); (transport == "" || transport == "tcp") && header != "" && header != "none" {
		return nil
	}
	if !(&SubClashService{}).applyTransport(m, transport, map[string]any{transport + "Settings": opts}) {
		return nil
	}
	if q.Get("alpn") != "" {
		m["alpn"] = strings.Split(q.Get("alpn"), ",")
	}
	if q.Get("sni") != "" {
		m["sni"] = q.Get("sni")
	}
	if q.Get("fp") != "" {
		m["client-fingerprint"] = q.Get("fp")
	}
	if security == "reality" {
		m["reality-opts"] = map[string]any{"public-key": q.Get("pbk"), "short-id": q.Get("sid")}
	}
	if val := q.Get("ech"); val != "" {
		if !service.ValidClientECH(val, q.Get("sni")) || strings.Contains(val, "://") || security != "tls" && m["type"] != "hysteria" && m["type"] != "hysteria2" {
			return nil
		}
		m["ech-opts"] = map[string]any{"enable": true, "config": val}
	}
	m["tls"] = security == "tls" || security == "reality"
	return importClash(m)
}

func importXray(node map[string]any, kind string) map[string]any {
	settings, _ := node["settings"].(map[string]any)
	stream, _ := node["streamSettings"].(map[string]any)
	if node["proxySettings"] != nil || stream["finalmask"] != nil {
		return nil
	}
	key := "servers"
	if kind == "vmess" || kind == "vless" {
		key = "vnext"
	}
	endpoints, _ := settings[key].([]any)
	endpoint := settings
	if len(endpoints) > 1 {
		return nil
	}
	if len(endpoints) == 1 {
		endpoint, _ = endpoints[0].(map[string]any)
	}
	m := map[string]any{"type": kind, "server": endpoint["address"], "port": endpoint["port"]}
	switch kind {
	case "vmess", "vless":
		user := endpoint
		if users, ok := endpoint["users"].([]any); ok {
			if len(users) != 1 {
				return nil
			}
			user, _ = users[0].(map[string]any)
		}
		if v := user["encryption"]; v != nil && v != "" && v != "none" {
			return nil
		}
		m["uuid"], m["flow"], m["cipher"] = user["id"], user["flow"], user["security"]
	case "socks", "http":
		if kind == "socks" {
			m["type"] = "socks5"
		}
		if endpoint["users"] != nil {
			users, ok := endpoint["users"].([]any)
			if !ok || len(users) > 1 {
				return nil
			}
			if len(users) == 1 {
				endpoint, _ = users[0].(map[string]any)
				if endpoint["user"] == nil {
					return nil
				}
			}
		}
		if endpoint["username"] != nil || endpoint["password"] != nil {
			return nil
		}
		if endpoint["user"] != nil || endpoint["pass"] != nil {
			user, ok := endpoint["user"].(string)
			pass, hasPass := endpoint["pass"].(string)
			if !ok || !hasPass || user == "" || pass == "" {
				return nil
			}
			m["username"], m["password"] = user, pass
		}
	case "trojan":
		m["password"] = endpoint["password"]
	case "shadowsocks":
		m["type"], m["cipher"], m["password"] = "ss", endpoint["method"], endpoint["password"]
	default:
		return nil
	}
	network, _ := stream["network"].(string)
	security, _ := stream["security"].(string)
	svc := SubClashService{}
	if !svc.applyTransport(m, network, stream) || !svc.applySecurity(m, security, stream) {
		return nil
	}
	if tls, _ := stream["tlsSettings"].(map[string]any); tls != nil {
		if tls["allowInsecure"] == true {
			return nil
		}
		if reason := (*subProfile)(nil).nativeECH(m, firstString(tls["echConfigList"])); reason != "" {
			return nil
		}
		if tls["alpn"] != nil {
			m["alpn"] = tls["alpn"]
		}
	}
	return importClash(m)
}

// Reverse preview uses the same validated draft as import. Reparse each link
// and fail the whole preview if it would drop any configured client option.
func exportSingLinks(draft string) (string, error) {
	var nodes []map[string]any
	if json.Unmarshal([]byte(draft), &nodes) != nil || len(nodes) == 0 {
		return "", errBadImport
	}
	var links []string
	for i, n := range nodes {
		if !safeSingNode(n) {
			return "", fmt.Errorf("proxy %d: %w", i+1, errBadImport)
		}
		kind := firstString(n["type"])
		if kind == "hysteria2" {
			if obfs, _ := n["obfs"].(map[string]any); obfs["type"] == "gecko" {
				return "", fmt.Errorf("proxy %d (hysteria2): Gecko requires the native format", i+1)
			}
		}
		link := singShareURL(n)
		if link == "" {
			return "", fmt.Errorf("proxy %d (%s): no compatible share link for these options", i+1, kind)
		}
		got := importShare(link)
		delete(n, "tag")
		if got == nil || !safeSingNode(got) || !validGeneratedLink(link) {
			return "", fmt.Errorf("proxy %d (%s): generated link failed validation", i+1, kind)
		}
		for k, v := range n {
			a, _ := json.Marshal(v)
			b, _ := json.Marshal(got[k])
			if string(a) != string(b) {
				return "", fmt.Errorf("proxy %d (%s): share link cannot preserve %s", i+1, kind, k)
			}
		}
		links = append(links, link)
	}
	return strings.Join(links, "\n"), nil
}

func singShareURL(n map[string]any) string {
	kind := firstString(n["type"])
	pass := firstString(n["password"])
	u := url.URL{Scheme: kind, Host: net.JoinHostPort(firstString(n["server"]), fmt.Sprint(n["server_port"])), Fragment: firstString(n["tag"]), User: url.User(pass)}
	q := url.Values{}
	set := func(key string, value any) {
		if s, _ := value.(string); s != "" {
			q.Set(key, s)
		}
	}
	tls, _ := n["tls"].(map[string]any)
	if tls["enabled"] == true {
		q.Set("security", "tls")
		set("sni", tls["server_name"])
		if values, ok := tls["alpn"].([]string); ok {
			q.Set("alpn", strings.Join(values, ","))
		}
		if arr, ok := tls["alpn"].([]any); ok {
			for _, v := range arr {
				q.Add("alpn", firstString(v))
			}
			q.Set("alpn", strings.Join(q["alpn"], ","))
		}
		utls, _ := tls["utls"].(map[string]any)
		set("fp", utls["fingerprint"])
		if r, ok := tls["reality"].(map[string]any); ok {
			q.Set("security", "reality")
			set("pbk", r["public_key"])
			set("sid", r["short_id"])
		}
		if ech, ok := tls["ech"].(map[string]any); ok {
			block, _ := pem.Decode([]byte(firstString(ech["config"])))
			if block == nil || block.Type != "ECH CONFIGS" {
				return ""
			}
			q.Set("ech", base64.StdEncoding.EncodeToString(block.Bytes))
		}
	} else if kind == "trojan" {
		q.Set("security", "none")
	}
	transport, _ := n["transport"].(map[string]any)
	set("type", transport["type"])
	set("path", transport["path"])
	if ed := importPort(transport["max_early_data"]); ed > 0 {
		sep := "?"
		if strings.Contains(q.Get("path"), "?") {
			sep = "&"
		}
		q.Set("path", fmt.Sprintf("%s%sed=%d", q.Get("path"), sep, ed))
	}
	set("serviceName", transport["service_name"])
	headers, _ := transport["headers"].(map[string]any)
	set("host", headers["Host"])
	if transport["type"] == "httpupgrade" {
		set("host", transport["host"])
	}
	switch kind {
	case "vless":
		u.User = url.User(firstString(n["uuid"]))
		set("flow", n["flow"])
		q.Set("encryption", "none")
	case "vmess":
		network := q.Get("type")
		if network == "" {
			network = "tcp"
		}
		path := q.Get("path")
		if network == "grpc" {
			path = q.Get("serviceName")
		}
		return buildVmessLink(map[string]any{"v": "2", "ps": u.Fragment, "add": n["server"], "port": u.Port(), "id": n["uuid"], "scy": n["security"], "net": network, "tls": q.Get("security"), "sni": q.Get("sni"), "fp": q.Get("fp"), "host": q.Get("host"), "path": path, "alpn": q.Get("alpn"), "ech": q.Get("ech")})
	case "shadowsocks":
		u.Scheme = "ss"
		u.User = url.User(base64.RawURLEncoding.EncodeToString([]byte(firstString(n["method"]) + ":" + pass)))
	case "trojan", "anytls":
	case "socks", "naive":
		u.Scheme = "socks5"
		if kind == "naive" {
			u.Scheme = "naive+https"
		}
		u.User = url.UserPassword(firstString(n["username"]), pass)
	case "hysteria":
		u.User = nil
		q.Del("security")
		q.Del("sni")
		set("auth", n["auth_str"])
		set("peer", tls["server_name"])
		if n["obfs"] != nil {
			q.Set("obfs", "xplus")
			set("obfsParam", n["obfs"])
		}
		q.Set("upmbps", fmt.Sprint(n["up_mbps"]))
		q.Set("downmbps", fmt.Sprint(n["down_mbps"]))
	case "hysteria2":
		opts, _ := n["obfs"].(map[string]any)
		set("obfs", opts["type"])
		set("obfs-password", opts["password"])
	case "tuic":
		u.User = url.UserPassword(firstString(n["uuid"]), pass)
		set("udp_relay_mode", n["udp_relay_mode"])
		set("congestion_control", n["congestion_control"])
	default:
		return ""
	}
	u.RawQuery = q.Encode()
	return u.String()
}

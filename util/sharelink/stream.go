package sharelink

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// network gives the core's other names one spelling. The JavaScript keeps them and then
// writes no transport settings, which loses the path and host.
func network(name string) (string, error) {
	switch name {
	case "", "raw", "none", "tcp":
		return "tcp", nil
	case "mkcp", "kcp":
		return "kcp", nil
	case "websocket", "ws":
		return "ws", nil
	case "splithttp", "xhttp":
		return "xhttp", nil
	case "grpc", "httpupgrade":
		return name, nil
	}
	return "", errors.New("unsupported transport")
}

func tcpSettings(header, host, path string) (object, error) {
	switch header {
	case "", "none":
		return object{"header": object{"type": "none"}}, nil
	case "http":
		if len(host)+len(path) > 4096 { // the core panics when the request is over 8 KiB
			return nil, errors.New("host and path are too long")
		}
		list := func(s string, def []string) []string {
			if s == "" {
				return def
			}
			return strings.Split(s, ",")
		}
		return object{"header": object{"type": "http", "request": object{
			"headers": object{"Host": list(host, []string{})},
			"path":    list(path, []string{"/"}),
		}}}, nil
	}
	return nil, errors.New("unsupported TCP header type")
}

// kcpSettings takes mtu and tti only, as the JavaScript: header and seed travel in fm.
func kcpSettings(mtu, tti string) object {
	positive := func(s string, def int) int {
		if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 31); err == nil && n > 0 {
			return int(n)
		}
		return def
	}
	return object{"mtu": positive(mtu, 1350), "tti": positive(tti, 20), "uplinkCapacity": 5,
		"downlinkCapacity": 20, "cwndMultiplier": 1, "maxSendingWindow": 1350}
}

func tlsSettings(sni string, alpn []string, fp, ech, vcn, pcs, cs string) object {
	out := object{"serverName": sni, "alpn": alpn, "fingerprint": fp, "echConfigList": strings.TrimSpace(ech),
		"verifyPeerCertByName": vcn, "pinnedPeerCertSha256": pcs}
	if cs != "" { // the panel writes it, the JavaScript drops it
		out["cipherSuites"] = cs
	}
	return out
}

func commaList(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// paramStream reads the parameters of vless, trojan and ss links.
func paramStream(q map[string]string) (object, error) {
	net, err := network(q["type"])
	if err != nil {
		return nil, err
	}
	security := q["security"]
	if security == "" {
		security = "none"
	}
	stream := object{"network": net, "security": security}
	switch net {
	case "tcp":
		if stream["tcpSettings"], err = tcpSettings(q["headerType"], q["host"], q["path"]); err != nil {
			return nil, err
		}
	case "kcp":
		stream["kcpSettings"] = kcpSettings(q["mtu"], q["tti"])
	case "ws":
		stream["wsSettings"] = object{"path": or(q, "path", "/"), "host": q["host"]}
	case "grpc":
		stream["grpcSettings"] = object{"serviceName": q["serviceName"], "authority": q["authority"], "multiMode": q["mode"] == "multi"}
	case "httpupgrade":
		stream["httpupgradeSettings"] = object{"path": or(q, "path", "/"), "host": q["host"]}
	case "xhttp":
		in := object{}
		for _, key := range []string{"path", "host", "mode"} {
			if v, ok := q[key]; ok {
				in[key] = v
			}
		}
		if v, ok := q["x_padding_bytes"]; ok {
			in["xPaddingBytes"] = v
		}
		var extra object
		if json.Unmarshal([]byte(q["extra"]), &extra) == nil && extra != nil {
			if _, ok := extra["xPaddingBytes"]; !ok {
				extra["xPaddingBytes"] = in["xPaddingBytes"]
			}
			in["extra"] = extra
		}
		if stream["xhttpSettings"], err = xhttp(in); err != nil {
			return nil, err
		}
	}
	switch security {
	case "none":
	case "tls":
		stream["tlsSettings"] = tlsSettings(q["sni"], commaList(q["alpn"]), q["fp"], q["ech"], q["vcn"], q["pcs"], q["cs"])
	case "reality":
		if q["pbk"] == "" {
			return nil, errors.New("REALITY without a public key")
		}
		stream["realitySettings"] = object{"publicKey": q["pbk"], "fingerprint": q["fp"], "serverName": q["sni"],
			"shortId": q["sid"], "spiderX": q["spx"], "mldsa65Verify": q["pqv"]}
	default:
		return nil, errors.New("unsupported security")
	}
	if mask := finalMask(q["fm"]); mask != nil {
		stream["finalmask"] = mask
	}
	return stream, nil
}

func vmess(rest string) (object, string, error) {
	data, _, _ := strings.Cut(rest, "#")
	text, err := unbase64(data)
	if err != nil {
		return nil, "", err
	}
	var in object
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	if decoder.Decode(&in) != nil || in == nil {
		return nil, "", errors.New("not a JSON object")
	}
	str := func(key string) string {
		switch v := in[key].(type) {
		case string:
			return v
		case json.Number:
			return v.String()
		}
		return ""
	}
	orSlash := func(key string) string {
		if _, ok := in[key]; !ok {
			return "/"
		}
		return str(key)
	}

	address, id := str("add"), str("id")
	if err := checkHost(address); err != nil {
		return nil, "", err
	}
	port, err := checkPort(str("port"))
	if err != nil {
		return nil, "", err
	}
	if id == "" {
		return nil, "", errors.New("no id")
	}
	net, err := network(str("net"))
	if err != nil {
		return nil, "", err
	}
	security := "none"
	if _, ok := in["tls"]; ok {
		security = str("tls")
	}
	switch security {
	case "", "none", "tls":
	default: // a vmess link has no fields for a REALITY key
		return nil, "", errors.New("unsupported security")
	}
	stream := object{"network": net, "security": security}
	switch net {
	case "tcp":
		if stream["tcpSettings"], err = tcpSettings(str("type"), str("host"), str("path")); err != nil {
			return nil, "", err
		}
	case "kcp":
		stream["kcpSettings"] = kcpSettings(str("mtu"), str("tti"))
	case "ws":
		stream["wsSettings"] = object{"path": orSlash("path"), "host": str("host")}
	case "grpc":
		stream["grpcSettings"] = object{"serviceName": str("path"), "authority": str("authority"), "multiMode": str("type") == "multi"}
	case "httpupgrade":
		stream["httpupgradeSettings"] = object{"path": orSlash("path"), "host": str("host")}
	case "xhttp":
		// every field that is not the link's own is an XHTTP setting
		settings := object{}
		if v, ok := in["x_padding_bytes"]; ok {
			settings["xPaddingBytes"] = v
		}
		for key, value := range in {
			switch key {
			case "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "tls", "sni", "alpn", "fp", "pcs", "vcn", "ech", "fm", "x_padding_bytes":
			default:
				settings[key] = value
			}
		}
		if stream["xhttpSettings"], err = xhttp(settings); err != nil {
			return nil, "", err
		}
	}
	if security == "tls" { // ech and cs: the panel writes them, the JavaScript drops them
		stream["tlsSettings"] = tlsSettings(str("sni"), commaList(str("alpn")), str("fp"), str("ech"), str("vcn"), str("pcs"), str("cs"))
	}
	if mask := finalMask(str("fm")); mask != nil {
		stream["finalmask"] = mask
	}
	user := object{"id": id}
	if scy := str("scy"); scy != "" {
		user["security"] = scy
	}
	settings := object{"vnext": []any{object{"address": address, "port": port, "users": []any{user}}}}
	return outbound("vmess", settings, stream), str("ps"), nil
}

// empty is what the JavaScript does not carry over from a link's JSON.
func empty(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case object:
		return len(v) == 0
	}
	return false
}

// truthy is JavaScript's idea of it, for values out of JSON.
func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0 && !math.IsNaN(v)
	case json.Number:
		f, _ := v.Float64()
		return f != 0
	}
	return true
}

func filled(in object) object {
	out := object{}
	for key, value := range in {
		if !empty(value) {
			out[key] = value
		}
	}
	return out
}

func withExtra(in object) object {
	extra, ok := in["extra"].(object)
	if !ok {
		return in
	}
	merged := filled(extra)
	for _, key := range []string{"path", "host", "mode"} {
		delete(merged, key)
		if v, ok := in[key]; ok {
			merged[key] = v
		}
	}
	return merged
}

// xhttp is xHTTPStreamSettings.fromJson(in).toJson(): every setting the core knows is kept,
// the form's defaults are added. "extra" replaces all but path, host and mode, as in the core.
func xhttp(in object) (object, error) {
	out := filled(only(withExtra(in), xhttpKeys))
	for from, to := range map[string]string{"sessionIDPlacement": "sessionPlacement", "sessionIDKey": "sessionKey"} {
		if v, ok := out[from]; ok {
			out[to] = v
			delete(out, from)
		}
	}
	for key, def := range map[string]any{"path": "/", "host": "", "mode": "", "noGRPCHeader": false} {
		if _, ok := out[key]; !ok {
			out[key] = def
		}
	}
	if _, ok := out["xmux"].(object); !ok {
		out["xmux"] = object{"maxConcurrency": "16-32", "maxConnections": 0, "cMaxReuseTimes": 0,
			"hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000", "hKeepAlivePeriod": 0}
	}
	download, _ := out["downloadSettings"].(object)
	session := sessionID(out["sessionIDTable"], out["sessionIDLength"])
	for _, key := range []string{"downloadSettings", "sessionIDTable", "sessionIDLength"} {
		delete(out, key)
	}
	for key, value := range session {
		out[key] = value
	}
	down, err := downloadSettings(download, out, session)
	if down != nil {
		out["downloadSettings"] = down
	}
	return out, err
}

var (
	sessionChars = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	sessionRange = regexp.MustCompile(`^(\d{1,3})(?:-(\d{1,3}))?$`)
	sessionSizes = map[string]int{"ALPHABET": 26, "Alphabet": 52, "BASE36": 36, "Base62": 62, "HEX": 16,
		"alphabet": 26, "base36": 36, "hex": 16, "number": 10}
)

// sessionID is the pair, or nothing when the core would refuse it and not start:
// fewer than 2^31 possible ids, a zero length or odd characters.
func sessionID(rawTable, rawLength any) object {
	table, _ := rawTable.(string)
	length := ""
	if rawLength != nil {
		length = strings.TrimSpace(fmt.Sprint(rawLength))
	}
	ends := sessionRange.FindStringSubmatch(length)
	if ends == nil || !sessionChars.MatchString(table) {
		return nil
	}
	from, _ := strconv.Atoi(ends[1])
	to := from
	if ends[2] != "" {
		to, _ = strconv.Atoi(ends[2])
	}
	from, to = min(from, to), max(from, to)
	size, known := sessionSizes[table]
	if !known {
		size = len(table)
	}
	room := 0.0
	for k := from; k <= to && room < 1<<31; k++ {
		room += math.Pow(float64(size), float64(k))
	}
	if from <= 0 || room < 1<<31 {
		return nil
	}
	return object{"sessionIDTable": table, "sessionIDLength": length}
}

// downloadSettings is the second endpoint for the download half, with the upload side's
// padding, session and sequence rules, which the server checks on both.
func downloadSettings(ds, up, session object) (object, error) {
	address, _ := ds["address"].(string)
	port := ds["port"]
	if port == nil {
		port = 443
	}
	if ds == nil || address == "" || !truthy(port) || up["mode"] == "stream-one" {
		return nil, nil
	}
	if err := checkHost(address); err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if _, err := checkPort(fmt.Sprint(port)); err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	security, _ := ds["security"].(string)
	if security == "" {
		security = "none"
	}
	sub := func(key string, def object) object {
		in, _ := ds[key].(object)
		for k, v := range in {
			def[k] = v
		}
		return def
	}

	key := "xhttpSettings"
	if ds[key] == nil {
		key = "splithttpSettings"
	}
	x := only(withExtra(sub(key, object{})), xhttpKeys)
	delete(x, "downloadSettings")
	own := sessionID(x["sessionIDTable"], x["sessionIDLength"])
	delete(x, "sessionIDTable")
	delete(x, "sessionIDLength")
	for k, v := range own {
		x[k] = v
	}
	for from, to := range map[string]string{"xPaddingBytes": "", "xPaddingObfsMode": "", "xPaddingKey": "", "xPaddingHeader": "",
		"xPaddingPlacement": "", "xPaddingMethod": "", "sessionPlacement": "sessionIDPlacement", "sessionKey": "sessionIDKey",
		"seqPlacement": "", "seqKey": ""} {
		if to == "" {
			to = from
		}
		if truthy(up[from]) {
			x[to] = up[from]
		}
	}
	for k, v := range session {
		x[k] = v
	}
	for _, k := range []string{"path", "host"} {
		if !truthy(x[k]) {
			x[k] = up[k]
		}
	}

	out := only(ds, downloadKeys)
	out["port"], out["network"], out["security"], out["xhttpSettings"] = port, "xhttp", security, filled(x)
	switch security {
	case "tls":
		out["tlsSettings"] = filled(sub("tlsSettings", object{}))
	case "reality":
		reality := sub("realitySettings", object{"fingerprint": "chrome"})
		if _, ok := reality["publicKey"]; !ok {
			reality["publicKey"] = reality["password"]
		}
		delete(reality, "password")
		out["realitySettings"] = filled(reality)
	}
	return out, nil
}

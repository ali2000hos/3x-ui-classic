package sharelink

import (
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The server that wrote a link is not trusted. With some values the core loads the
// outbound and then crashes, hangs or runs out of memory when it dials, for everyone.

// xhttpKeys and downloadKeys are what the core reads. It matches names without case and
// takes the last of two, so another spelling would get past the code that knows a key.
var (
	xhttpKeys = []string{"path", "host", "mode", "headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader",
		"xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionPlacement", "sessionKey", "sessionIDPlacement", "sessionIDKey",
		"sessionIDTable", "sessionIDLength", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize",
		"noGRPCHeader", "noSSEHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs",
		"serverMaxHeaderBytes", "xmux", "downloadSettings", "h2Params"}
	downloadKeys = []string{"address", "port", "security", "finalmask"} // the rest is written by downloadSettings
)

func only(in object, keys []string) object {
	out := object{}
	for _, key := range keys {
		if v, ok := in[key]; ok {
			out[key] = v
		}
	}
	return out
}

// sizes are the settings, in lower case, that become an allocation, a count, an index or a
// sleep that nothing can end. None may be negative.
var sizes = map[string]int64{
	"xpaddingbytes": math.MaxUint16, "rand": 8192, "mtu": 8192, "sessionidlength": 999,
	"uplinkchunksize": maxWindow, "scmaxeachpostbytes": maxWindow, "length": maxWindow, "lengths": maxWindow, "maxsplit": maxWindow,
	"initstreamreceivewindow": maxWindow, "maxstreamreceivewindow": maxWindow, "initconnectionreceivewindow": maxWindow,
	"maxconnectionreceivewindow": maxWindow, "maxincomingstreams": maxWindow,
	"maxreceivebufferperconnection": maxWindow, "maxreceivebufferperstream": maxWindow, "maxreadframesize": maxWindow, // h2Params
	"delay": maxDelay, "delays": maxDelay, "reset": maxDelay, "interval": maxDelay, "scminpostsintervalms": maxDelay,
}

const (
	maxWindow = 64 << 20
	maxDelay  = 60000 // ms
	maxMask   = 8192  // the length of all masks together, each item of which costs up to "rand" bytes
)

var sizeRange = regexp.MustCompile(`^(\d{1,10})(?:-(\d{1,10}))?$`)

func within(value any, limit int64) bool {
	switch v := value.(type) {
	case nil:
		return true
	case float64:
		return v >= 0 && v <= float64(limit)
	case string:
		ends := sizeRange.FindStringSubmatch(v)
		return v == "" || ends != nil && !slices.ContainsFunc(ends[1:], func(end string) bool {
			n, _ := strconv.ParseInt(end, 10, 64)
			return n > limit
		})
	case []any:
		return !slices.ContainsFunc(v, func(item any) bool { return !within(item, limit) })
	}
	return false
}

var (
	bigNumber  = regexp.MustCompile(`\d{5,}`)
	hugeNumber = regexp.MustCompile(`\d{6,}`)
	paddings   = regexp.MustCompile(`^[\d-]+$`)
)

// checkSetting looks at one setting, its name in lower case.
func checkSetting(key string, value any) error {
	if limit, ok := sizes[key]; ok && !within(value, limit) {
		return errors.New("a size is out of range")
	}
	text, _ := value.(string)
	switch key {
	case "host", "address", "servername": // the core panics on a Host header that has no ASCII form
		if strings.ContainsFunc(text, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return errors.New("bad host")
		}
	case "fingerprint": // those with a session key they do not have make REALITY panic
		if strings.Contains(strings.ToLower(text), "psk") {
			return errors.New("fingerprint is not accepted from a link")
		}
	case "echconfiglist": // h2c: is not encrypted at all
		if strings.Contains(strings.ToLower(text), "h2c://") {
			return errors.New("ECH server is not accepted from a link")
		}
	case "encryption": // VLESS: the key parts have letters, the lengths and pauses in ms have none
		for _, part := range strings.Split(text, ".") {
			if paddings.MatchString(part) && hugeNumber.MatchString(part) {
				return errors.New("a size is out of range")
			}
		}
	case "spiderx": // REALITY reads amounts and pauses in ms out of its query, words count as 0
		u, err := url.Parse(text)
		if err != nil {
			return errors.New("bad spiderX")
		}
		q := u.Query()
		if bigNumber.MatchString(q.Get("p")+" "+q.Get("c")+" "+q.Get("t")) || hugeNumber.MatchString(q.Get("i")+" "+q.Get("r")) {
			return errors.New("a size is out of range")
		}
	case "remoteports": // the core makes a list of every single port
		if number, ok := value.(float64); ok {
			text = strconv.FormatFloat(number, 'f', -1, 64)
		}
		total := 0
		for _, item := range strings.Split(text, ",") {
			if item = strings.TrimSpace(item); item == "" {
				continue
			}
			from, to, both := strings.Cut(item, "-")
			if !both {
				to = from
			}
			low, err := checkPort(from)
			high, err2 := checkPort(to)
			if total += high - low + 1; err != nil || err2 != nil || high < low || total > math.MaxUint16 {
				return errors.New("bad port list")
			}
		}
	case "finalmask":
		return checkMasks(value)
	}
	return nil
}

// masks are the disguises other tools put in a link; the last eight names are older ones of
// mkcp-legacy. The core has more, which load files, go through further servers, or multiply
// what is sent (sudoku).
var masks = map[string][]string{
	"tcp": {"fragment", "header-custom"},
	"udp": {"salamander", "noise", "header-custom", "udphop", "xicmp", "mkcp-legacy", "mkcp-original", "mkcp-aes128gcm",
		"header-dns", "header-dtls", "header-srtp", "header-utp", "header-wechat", "header-wireguard"},
}

func checkMasks(value any) error {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maxMask {
		return errors.New("masks are too long")
	}
	in, _ := value.(object)
	for kind, value := range in {
		if kind == "quicParams" {
			continue
		}
		list, ok := value.([]any)
		if !ok && value != nil || len(list) > 3 {
			return errors.New("bad mask list")
		}
		headers, gecko, others := false, false, false
		for _, item := range list {
			mask, _ := item.(object)
			name, _ := mask["type"].(string)
			if len(only(mask, []string{"type", "settings"})) != len(mask) || !slices.Contains(masks[kind], name) {
				return errors.New("mask is not accepted from a link")
			}
			settings, _ := mask["settings"].(object)
			seals, known := false, settings
			switch name {
			case "salamander":
				known = only(settings, []string{"password", "packetSize"})
				gecko = gecko || truthy(settings["packetSize"])
			case "mkcp-legacy":
				known = only(settings, []string{"header", "value"})
				seals = !truthy(settings["header"])
			case "mkcp-original", "mkcp-aes128gcm":
				seals = true
			case "udphop", "xicmp": // they only choose the way of a packet
				continue
			case "noise", "header-custom":
				others = true
				continue
			}
			// the last one is opened first, and an empty rest makes the core panic on the next header
			if len(known) != len(settings) || seals && headers {
				return errors.New("masks cannot be combined like this")
			}
			headers = true
		}
		// salamander with a packet size panics on a packet that another mask made too long
		if kind == "udp" && gecko && (others || len(list) > 2) {
			return errors.New("masks cannot be combined like this")
		}
	}
	return nil
}

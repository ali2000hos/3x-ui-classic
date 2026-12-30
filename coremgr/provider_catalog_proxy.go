package coremgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const nordSOCKSDirectory = "https://support.nordvpn.com/hc/en-us/articles/19449763497489-How-to-set-up-a-NordVPN-SOCKS5-proxy-in-uTorrent"

var nordSOCKSName = regexp.MustCompile(`^([a-z]+(-[a-z]+)*\.)?[a-z]{2}\.socks\.nordhold\.net$`)
var errCatalog = errors.New("no compatible public proxy available")

func nordSOCKSSupported(i Instance) bool {
	if i.Options["provider"] != "nord" || i.Options["method"] != "socks5" {
		return false
	}
	p, err := providerProxy("socks5", i.Options["profile"])
	return err == nil && p["server_port"] == 1080 && p["username"] != "" && nordSOCKSName.MatchString(p["server"].(string))
}

func nordSOCKS(ctx context.Context, c *http.Client, i Instance, skip map[string]bool) (Instance, string, error) {
	if !nordSOCKSSupported(i) {
		return Instance{}, "", errCatalog
	}
	raw, e := providerPublicGET(ctx, c, nordSOCKSDirectory, 2<<20)
	if e != nil {
		return Instance{}, "", e
	}
	p, _ := providerProxy("socks5", i.Options["profile"])
	var hosts []string
	seen := maps.Clone(skip)
	if seen == nil {
		seen = map[string]bool{}
	}
	for _, host := range strings.FieldsFunc(string(raw), func(r rune) bool { return strings.ContainsRune(" <>\r\n\t", r) }) {
		if !seen[host] && host != p["server"] && nordSOCKSName.MatchString(host) {
			hosts = append(hosts, host)
			seen[host] = true
		}
	}
	if len(hosts) == 0 {
		return Instance{}, "", errCatalog
	}
	host := hosts[rand.IntN(len(hosts))]
	b, _ := json.Marshal(map[string]any{"server": host + ":1080", "username": p["username"], "password": p["password"]})
	i.Options = maps.Clone(i.Options)
	i.Options["profile"] = string(b)
	return i, host, nil
}

// Reuse the subscription parser and the panel's public-only resolver. Neither
// the URL nor a subscription link may be used for an event or retry identifier.
var ProviderFeed func(string, string) ([]string, string, error)
var ResolveProviderPeer func(context.Context, string) (string, error)

func validFeedURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && len(raw) <= 8192 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}
func subscriptionSupported(i Instance) bool {
	o := i.Options
	return (o["provider"] == "custom" || o["provider"] == "torguard") && o["method"] == "v2ray" && ProviderLinks != nil && ResolveProviderPeer != nil && (validFeedURL(o["extra"]) && ProviderFeed != nil || o["extra"] == "" && strings.Contains(strings.TrimSpace(o["profile"]), "\n"))
}
func subscriptionExit(ctx context.Context, i Instance, skip map[string]bool) (Instance, string, error) {
	if !subscriptionSupported(i) {
		return Instance{}, "", errCatalog
	}
	raw := i.Options["profile"]
	if o := i.Options; o["planFeed"] != "" && useSyncedCatalog(i) {
		raw = o["planFeed"]
	} else if source := i.Options["extra"]; source != "" {
		_, links, e := ProviderFeed(source, "")
		if e != nil {
			return Instance{}, "", errCatalog
		}
		raw = links
	}
	list := strings.Split(strings.TrimSpace(raw), "\n")
	if len(list) > 512 {
		return Instance{}, "", errCatalog
	}
	order := rand.Perm(len(list))
	for _, idx := range order {
		id := fmt.Sprintf("subscription #%d", idx+1)
		link := strings.TrimSpace(list[idx])
		if skip[id] || link == "" {
			continue
		}
		nodes, e := ProviderLinks(link)
		var parsed []map[string]any
		if e != nil || json.Unmarshal([]byte(nodes), &parsed) != nil || len(parsed) != 1 {
			continue
		}
		host, _ := parsed[0]["server"].(string)
		if host == "" {
			continue
		}
		ip, e := ResolveProviderPeer(ctx, host)
		if e != nil || net.ParseIP(ip) == nil {
			return Instance{}, id, errCatalog
		}
		i.Options = maps.Clone(i.Options)
		i.Options["profile"] = link
		delete(i.Options, "extra")
		i.resolvedPeer = ip
		return i, id, nil
	}
	return Instance{}, "", errCatalog
}

func pinSubscriptionPeer(node map[string]any, ip string) {
	original, _ := node["server"].(string)
	node["server"] = ip
	if net.ParseIP(original) != nil {
		return
	}
	if tls, ok := node["tls"].(map[string]any); ok && tls["enabled"] == true && (tls["server_name"] == nil || tls["server_name"] == "") {
		tls["server_name"] = original
	}
	if tr, ok := node["transport"].(map[string]any); ok && tr["type"] == "ws" {
		headers, _ := tr["headers"].(map[string]any)
		if headers == nil {
			headers = map[string]any{}
			tr["headers"] = headers
		}
		for k := range headers {
			if strings.EqualFold(k, "host") {
				return
			}
		}
		headers["Host"] = original
	}
}

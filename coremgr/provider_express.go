package coremgr

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

var expressLocation = regexp.MustCompile(`^[\p{L}][\p{L}0-9 .()'’\[\]-]{0,95}$`)

// ListExpressRelays lists advertised app locations, not endpoints or account entitlements.
func ListExpressRelays(ctx context.Context, client *http.Client) ([]string, error) {
	raw, err := providerPublicGET(ctx, client, "https://www.expressvpn.com/vpn-server", 4<<20)
	if err != nil {
		return nil, err
	}
	bad := errors.New("ExpressVPN location list unavailable or incompatible")
	z := html.NewTokenizer(bytes.NewReader(raw))
	locations := map[string]bool{}
	for {
		switch z.Next() {
		case html.ErrorToken:
			if z.Err() != io.EOF || len(locations) == 0 {
				return nil, bad
			}
			return slices.Sorted(maps.Keys(locations)), nil
		case html.StartTagToken:
			name, _ := z.TagName()
			if string(name) != "tr" {
				continue
			}
			var single bool
			var location string
			for {
				key, val, more := z.TagAttr()
				switch string(key) {
				case "class":
					single = slices.Contains(strings.Fields(string(val)), "single-cluster")
				case "data-server-location":
					location = strings.TrimSpace(string(val))
				}
				if !more {
					break
				}
			}
			if single && expressLocation.MatchString(location) {
				locations[location] = true
				if len(locations) > 2048 {
					return nil, bad
				}
			}
		}
	}
}

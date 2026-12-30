package coremgr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

// Only expose the selector to the browser. The public relay list also contains
// QUIC authorization values which must stay out of responses and events.
type MullvadRelay struct {
	Host, Country, City    string
	Methods                []string
	ports                  [][2]uint16
	endpoint, key, gateway string
	extra                  map[string]string
}

var (
	errMullvadAPI    = errors.New("Mullvad API unavailable or invalid response")
	errMullvadDevice = errors.New("Mullvad device registration could not be verified. Check your devices before retrying")
	mullvadLocation  = regexp.MustCompile(`^[a-z]{2}-[a-z]{3}$`)
	mullvadHost      = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	mullvadNumber    = regexp.MustCompile(`^[0-9]{16}$`)
)

// Fixed origin, no redirects, no raw request or response data in errors.
// See mullvad-api/src/{access,device,relay_list}.rs in mullvadvpn-app.
func mullvadRequest(ctx context.Context, client *http.Client, method, path, token string, body, result any) error {
	if client == nil {
		return errMullvadAPI
	}
	c := *client
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return errMullvadAPI
		}
		payload = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://api.mullvad.net"+path, payload)
	if err != nil {
		return errMullvadAPI
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return errMullvadAPI
	}
	defer resp.Body.Close()
	const limit = 16 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return errMullvadAPI
	}
	if resp.StatusCode == 429 {
		return errors.New("Mullvad rate limit reached. Try again later")
	}
	if method == "DELETE" && resp.StatusCode == 204 {
		return nil
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return errors.New("Mullvad refused authorization")
	}
	if method == "POST" && path == "/accounts/v1/devices" && resp.StatusCode != 201 {
		var failure struct{ Code string }
		if json.Unmarshal(b, &failure) == nil && failure.Code == "MAX_DEVICES_REACHED" {
			return errors.New("Mullvad device limit reached. Review devices in your Mullvad account")
		}
		return errMullvadAPI
	}
	if (resp.StatusCode != 200 && resp.StatusCode != 201) || result == nil || json.Unmarshal(b, result) != nil {
		return errMullvadAPI
	}
	return nil
}

func ListMullvadRelays(ctx context.Context, client *http.Client) ([]MullvadRelay, error) {
	var response struct {
		Wireguard struct {
			Gateway string      `json:"ipv4_gateway"`
			Ports   [][2]uint16 `json:"port_ranges"`
			SS      [][2]uint16 `json:"shadowsocks_port_ranges"`
			Relays  []struct {
				Hostname, Location string
				Active             bool
				IP                 string `json:"ipv4_addr_in"`
				Key                string `json:"public_key"`
				Features           struct {
					LWO   *struct{}
					LWOv2 *struct{} `json:"lwo_v2"`
					QUIC  *struct {
						Domain, Token string
						Addresses     []string `json:"addr_in"`
					}
				}
			}
		}
	}
	raw, err := providerPublicGET(ctx, client, "https://api.mullvad.net/app/v1/relays", 4<<20)
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(raw, &response) != nil {
		return nil, errMullvadAPI
	}
	wg := response.Wireguard
	if !slices.ContainsFunc(wg.Ports, func(r [2]uint16) bool { return r[0] <= 51820 && r[1] >= 51820 }) || wg.Gateway != "10.64.0.1" {
		return nil, errMullvadAPI
	}
	var relays []MullvadRelay
	for _, row := range wg.Relays {
		host, location := strings.ToLower(row.Hostname), strings.ToLower(row.Location)
		if !row.Active || !mullvadHost.MatchString(host) || !mullvadLocation.MatchString(location) || !providerPublicIP(row.IP) || len(row.Key) != 44 || strings.ContainsAny(row.Key, "\r\n") {
			continue
		}
		r := MullvadRelay{ports: wg.Ports, Host: host, Country: location[:2], City: location[3:], endpoint: row.IP + ":51820", key: row.Key, gateway: wg.Gateway, Methods: []string{"wireguard", "wg-socks"}, extra: map[string]string{}}
		if row.Features.LWOv2 != nil {
			r.extra["lwo"] = `{"version":2}`
		}
		if row.Features.LWO != nil || row.Features.LWOv2 != nil {
			r.Methods = append(r.Methods, "lwo")
		}
		add := func(method string, options map[string]string) {
			b, _ := json.Marshal(options)
			r.extra[method] = string(b)
			r.Methods = append(r.Methods, method)
		}
		add("udp2tcp", map[string]string{"endpoint": row.IP + ":443"})
		for _, ports := range wg.SS {
			if ports[0] > 0 && ports[0] <= ports[1] {
				add("shadowsocks", map[string]string{"endpoint": fmt.Sprintf("%s:%d", row.IP, ports[0])})
				break
			}
		}
		if q := row.Features.QUIC; q != nil && dnsName(q.Domain) && q.Token != "" {
			for _, ip := range q.Addresses {
				if providerPublicIP(ip) {
					add("quic", map[string]string{"endpoint": ip + ":443", "hostname": q.Domain, "token": q.Token})
					break
				}
			}
		}
		relays = append(relays, r)
	}
	if len(relays) == 0 {
		return nil, errMullvadAPI
	}
	return relays, nil
}

func (r MullvadRelay) profile(private, address string) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s\n", private, address, r.gateway, r.key, r.endpoint)
}

// ProvisionMullvad registers a fresh public key once. The caller must invoke
// rollback if local profile creation fails. Never evict another device.
func ProvisionMullvad(ctx context.Context, client *http.Client, i Instance, number, relay string) (Instance, func() error, error) {
	number = strings.ReplaceAll(strings.TrimSpace(number), " ", "")
	id, method := ProviderOf(i)
	if !mullvadNumber.MatchString(number) || id != "mullvad" || i.Options["profile"] != "" || i.Options["extra"] != "" || !valid.MatchString(i.Name) {
		return Instance{}, nil, errors.New("Mullvad needs a 16-digit account number and a new empty profile")
	}
	for _, s := range []string{i.Name, i.Options["account"], i.Options["city"], i.Options["country"]} {
		if strings.Contains(strings.ReplaceAll(s, " ", ""), number) {
			return Instance{}, nil, errors.New("do not use an account number in public labels")
		}
	}
	relays, err := ListMullvadRelays(ctx, client)
	if err != nil {
		return Instance{}, nil, err
	}
	host, port, explicit := strings.Cut(relay, ":")
	if explicit && method != "lwo" {
		return Instance{}, nil, errors.New("port override requires LWO")
	}
	match := func(filter, s string) bool { return filter == "" || strings.EqualFold(filter, s) }
	relays = slices.DeleteFunc(relays, func(r MullvadRelay) bool {
		return !match(host, r.Host) || !match(i.Options["country"], r.Country) || !match(i.Options["city"], r.City) || !slices.Contains(r.Methods, method)
	})
	if len(relays) == 0 {
		return Instance{}, nil, errors.New("no active Mullvad relay matches the selected protocol and location")
	}
	r := relays[rand.IntN(len(relays))]
	// LWO uses the WireGuard relay's published UDP port ranges.
	if explicit {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || !slices.ContainsFunc(r.ports, func(pair [2]uint16) bool { return uint64(pair[0]) <= n && n <= uint64(pair[1]) }) {
			return Instance{}, nil, errors.New("LWO port is outside the advertised WireGuard ranges")
		}
		ip, _, _ := strings.Cut(r.endpoint, ":")
		r.endpoint = ip + ":" + strconv.Itoa(int(n))
	}
	private, public, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		return Instance{}, nil, errMullvadAPI
	}
	i.Options = maps.Clone(i.Options)
	i.Options["country"], i.Options["city"], i.Options["extra"] = r.Country, r.City, r.extra[method]
	configure := func(address string) error {
		i.Options["profile"] = r.profile(private, address)
		_, _, err := providerConfig(i, false)
		return err
	}
	if err := configure("10.64.0.2/32"); err != nil {
		return Instance{}, nil, err
	}
	var auth struct {
		Token string `json:"access_token"`
	}
	if err = mullvadRequest(ctx, client, "POST", "/auth/v1/token", "", map[string]string{"account_number": number}, &auth); err != nil {
		return Instance{}, nil, err
	}
	if auth.Token == "" || strings.ContainsAny(auth.Token, "\r\n ") {
		return Instance{}, nil, errMullvadAPI
	}
	var device struct {
		ID, Pubkey string
		IPv4       string `json:"ipv4_address"`
		IPv6       string `json:"ipv6_address"`
	}
	if err = mullvadRequest(ctx, client, "POST", "/accounts/v1/devices", auth.Token, map[string]any{"pubkey": public, "hijack_dns": false}, &device); err != nil {
		if errors.Is(err, errMullvadAPI) {
			err = errMullvadDevice
		}
		return Instance{}, nil, err
	}
	if uuid.Validate(device.ID) != nil || len(device.ID) != 36 || device.Pubkey != public {
		return Instance{}, nil, errMullvadDevice
	}
	rollback := func() error {
		cleanup, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		return mullvadRequest(cleanup, client, "DELETE", "/accounts/v1/devices/"+device.ID, auth.Token, nil, nil)
	}
	ip4, e4 := netip.ParsePrefix(device.IPv4)
	ip6, e6 := netip.ParsePrefix(device.IPv6)
	if e4 != nil || e6 != nil || !ip4.Addr().Is4() || !ip6.Addr().Is6() || configure(ip4.String()+", "+ip6.String()) != nil {
		if rollback() != nil {
			return Instance{}, nil, errMullvadDevice
		}
		return Instance{}, nil, errMullvadAPI
	}
	return i, rollback, nil
}

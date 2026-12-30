package coremgr

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// This public server list is shared with the mobile app. The group certificate
// name (ovpn_x509) differs from its node's hostname. IP3 is not OpenVPN.
type windscribeNode struct{ ip, name, country, city string }

func windscribeNodes(ctx context.Context, c *http.Client) (map[string]windscribeNode, error) {
	var response struct {
		Data []struct {
			Country string `json:"country_code"`
			Status  int
			Groups  []struct {
				City  string
				Name  string `json:"ovpn_x509"`
				Nodes []struct{ Hostname, IP, IP2 string }
			}
		}
	}
	raw, err := providerPublicGET(ctx, c, "https://assets.windscribe.com/serverlist/mob-v2/1/"+strconv.FormatInt(time.Now().Unix(), 10), 2<<20)
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(raw, &response) != nil {
		return nil, errors.New("invalid Windscribe server list")
	}
	nodes := make(map[string]windscribeNode)
	for _, region := range response.Data {
		if region.Status != 1 || len(region.Country) != 2 {
			continue
		}
		for _, group := range region.Groups {
			if !dnsName(group.Name) || !strings.HasSuffix(group.Name, ".windscribe.com") {
				continue
			}
			for _, n := range group.Nodes {
				host := strings.ToLower(n.Hostname)
				if !dnsName(host) {
					continue
				}
				ip := n.IP
				if !providerPublicIP(ip) {
					ip = n.IP2
				}
				if !providerPublicIP(ip) {
					continue
				}
				node := windscribeNode{ip, group.Name, strings.ToLower(region.Country), group.City}
				if previous, found := nodes[host]; found && previous != node {
					return nil, errors.New("ambiguous Windscribe server")
				}
				nodes[host] = node
			}
		}
	}
	if len(nodes) == 0 {
		return nil, errors.New("no compatible Windscribe OpenVPN servers")
	}
	return nodes, nil
}

func ListWindscribeLocations(ctx context.Context, c *http.Client, allowed []string) ([]RelayLocation, error) {
	nodes, err := windscribeNodes(ctx, c)
	if err != nil {
		return nil, err
	}
	out := []RelayLocation{}
	for _, host := range slices.Sorted(maps.Keys(nodes)) {
		if allowed != nil && !slices.Contains(allowed, host) {
			continue
		}
		v := nodes[host]
		for _, mode := range []string{"/udp", "/tcp"} {
			out = append(out, RelayLocation{host + mode, v.country, v.city})
		}
	}
	return out, nil
}
func ListWindscribeRelays(ctx context.Context, client *http.Client) ([]string, error) {
	nodes, err := windscribeNodes(ctx, client)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(nodes)), nil
}

// WSNet's CA bundle has an internal HTTP CA followed by the VPN Node CA X1.
// Its emergency profile uses a DIFFERENT CA. Extract only the shared public
// TLS-auth block, never its connection settings, account or server addresses.
const windscribeSource = "https://raw.githubusercontent.com/Windscribe/wsnet/658beeac643d2da6c21e033ce804cf50207ba1ff/resources/"

func ProvisionWindscribe(ctx context.Context, client *http.Client, i Instance, relay string) (Instance, error) {
	host, network, err := serviceRelay(i, "windscribe", relay)
	if err != nil {
		return Instance{}, err
	}
	missing := errors.New("choose a listed Windscribe OpenVPN server")
	if !dnsName(host) {
		return Instance{}, missing
	}
	nodes, err := windscribeNodes(ctx, client)
	if err != nil {
		return Instance{}, err
	}
	node, ok := nodes[host]
	if !ok {
		return Instance{}, missing
	}
	ca, err := providerPinnedGET(ctx, client, windscribeSource+"windscribe_cert.crt", "f26980208d31b36145e47f501d07368318ed89a53a790eedcd8c0a9b059cfff9")
	if err != nil {
		return Instance{}, err
	}
	profile, err := providerPinnedGET(ctx, client, windscribeSource+"emergency.ovpn", "91d0e2a07408e9efef8daba2f82247c815da9f0db680ba2b553eb1ab9c16a18f")
	if err != nil {
		return Instance{}, err
	}
	_, remaining := pem.Decode([]byte(ca))
	cert, _ := pem.Decode(remaining)
	_, part, start := strings.Cut(profile, "<tls-auth>")
	wrap, _, end := strings.Cut(part, "</tls-auth>")
	if cert == nil || cert.Type != "CERTIFICATE" || !start || !end {
		return Instance{}, errors.New("invalid Windscribe public material")
	}
	port := 1194
	if network == "tcp" {
		port = 443
	}
	raw := fmt.Sprintf(`client
dev tun
proto %s
remote %s %d
nobind
remote-cert-tls server
verify-x509-name %s name
auth-user-pass
cipher AES-256-GCM
auth SHA512
reneg-sec 0
key-direction 1
<ca>
%s</ca>
<tls-auth>
%s
</tls-auth>
`, network, node.ip, port, node.name, pem.EncodeToMemory(cert), strings.TrimSpace(wrap))
	i.Options = maps.Clone(i.Options)
	i.Options["profile"], i.Options["country"], i.Options["city"] = raw, node.country, node.city
	if _, _, err = providerConfig(i, false); err != nil {
		return Instance{}, errors.New("invalid Windscribe OpenVPN profile")
	}
	return i, nil
}

package service

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// PiaService builds a WireGuard outbound for a Private Internet Access account.
// It stores nothing: the password and the token live only for one request.
type PiaService struct {
	tokenURL   string // the zero value means PIA's own addresses
	listURL    string
	addKeyPort int
}

// PiaRegion is a region with at least one WireGuard server.
type PiaRegion struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
	ip      netip.Addr
	host    string
}

func piaClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: externalTransport(transport),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return common.NewError("PIA answered with a redirect")
		},
	}
}

func piaBody(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, common.NewError("PIA answered:", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
}

// Regions reads PIA's public server list.
func (s *PiaService) Regions() ([]PiaRegion, error) {
	listURL := s.listURL
	if listURL == "" {
		listURL = "https://serverlist.piaservers.net/vpninfo/servers/v6"
	}
	resp, err := piaClient(nil).Get(listURL)
	if err != nil {
		return nil, err
	}
	body, err := piaBody(resp)
	if err != nil {
		return nil, err
	}
	return parsePiaRegions(body)
}

func parsePiaRegions(body []byte) ([]PiaRegion, error) {
	var list struct {
		Regions []struct {
			ID, Name, Country string
			Offline           bool
			Servers           struct {
				WG []struct{ IP, CN string }
			}
		}
	}
	// a signature follows the JSON, so only the first value is read
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&list); err != nil {
		return nil, common.NewError("PIA sent an unreadable server list:", err)
	}
	var regions []PiaRegion
	for _, r := range list.Regions {
		if r.Offline || r.ID == "" {
			continue
		}
		for _, server := range r.Servers.WG {
			ip, err := netip.ParseAddr(server.IP)
			if err != nil || server.CN == "" {
				continue
			}
			regions = append(regions, PiaRegion{ID: r.ID, Name: r.Name, Country: r.Country, ip: ip, host: server.CN})
			break
		}
	}
	if len(regions) == 0 {
		return nil, common.NewError("PIA lists no WireGuard region")
	}
	slices.SortFunc(regions, func(a, b PiaRegion) int { return strings.Compare(a.Name, b.Name) })
	return regions, nil
}

func (s *PiaService) token(username, password string) (string, error) {
	tokenURL := s.tokenURL
	if tokenURL == "" {
		tokenURL = "https://www.privateinternetaccess.com/api/client/v2/token"
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	_ = form.WriteField("username", username)
	_ = form.WriteField("password", password)
	if err := form.Close(); err != nil {
		return "", err
	}
	resp, err := piaClient(nil).Post(tokenURL, form.FormDataContentType(), &body)
	if err != nil {
		return "", err
	}
	answer, err := piaBody(resp)
	if err != nil {
		return "", common.NewError("PIA refused the login:", err)
	}
	var token struct{ Token string }
	if err := json.Unmarshal(answer, &token); err != nil || token.Token == "" {
		return "", common.NewError("PIA sent no token")
	}
	return token.Token, nil
}

// Outbound logs in, registers a new WireGuard key with a server of the region and returns
// the outbound. ca is PIA's certificate authority (ca.rsa.4096.crt), which signs its
// WireGuard servers and is not part of the system's roots.
func (s *PiaService) Outbound(username, password, regionID, ca string) (map[string]any, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		return nil, common.NewError("the PIA CA certificate is not a PEM certificate")
	}
	regions, err := s.Regions()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(regions, func(r PiaRegion) bool { return r.ID == regionID })
	if i < 0 {
		return nil, common.NewError("no such PIA region:", regionID)
	}
	region := regions[i]
	token, err := s.token(username, password)
	if err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	port := s.addKeyPort
	if port == 0 {
		port = 1337
	}
	address := net.JoinHostPort(region.ip.String(), strconv.Itoa(port))
	transport := &http.Transport{
		// the certificate names the server, the list gives its address
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second},
				Config: &tls.Config{ServerName: region.host, RootCAs: roots, MinVersion: tls.VersionTLS12}}
			return dialer.DialContext(ctx, network, address)
		},
		DisableKeepAlives: true,
	}
	query := url.Values{"pt": {token}, "pubkey": {base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())}}
	resp, err := piaClient(transport).Get("https://" + net.JoinHostPort(region.host, strconv.Itoa(port)) + "/addKey?" + query.Encode())
	if err != nil {
		if urlErr, ok := err.(*url.Error); ok {
			err = urlErr.Err // the URL carries the token
		}
		return nil, common.NewError("could not register the key with PIA:", err)
	}
	answer, err := piaBody(resp)
	if err != nil {
		return nil, err
	}
	var peer struct {
		Status     string `json:"status"`
		PeerIP     string `json:"peer_ip"`
		ServerKey  string `json:"server_key"`
		ServerIP   string `json:"server_ip"`
		ServerPort int    `json:"server_port"`
	}
	if err := json.Unmarshal(answer, &peer); err != nil || peer.Status != "OK" {
		return nil, common.NewError("PIA refused the key")
	}
	peerIP, err1 := netip.ParseAddr(strings.TrimSuffix(peer.PeerIP, "/32"))
	serverIP, err2 := netip.ParseAddr(peer.ServerIP)
	serverKey, err3 := base64.StdEncoding.DecodeString(peer.ServerKey)
	if err1 != nil || err2 != nil || err3 != nil || len(serverKey) != 32 || peer.ServerPort < 1 || peer.ServerPort > 65535 {
		return nil, common.NewError("PIA sent an incomplete answer")
	}
	return map[string]any{
		"tag":      "pia-" + region.ID,
		"protocol": "wireguard",
		"settings": map[string]any{
			"secretKey": base64.StdEncoding.EncodeToString(key.Bytes()),
			"address":   []string{peerIP.String() + "/32"},
			"peers": []any{map[string]any{
				"publicKey": peer.ServerKey,
				"endpoint":  net.JoinHostPort(serverIP.String(), strconv.Itoa(peer.ServerPort)),
				"keepAlive": 25,
			}},
			"noKernelTun": false,
		},
	}, nil
}

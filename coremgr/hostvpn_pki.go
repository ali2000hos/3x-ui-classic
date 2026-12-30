package coremgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type vpnIssuer struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func vpnKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	b, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}
func vpnCertPEM(raw []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}
func vpnSerial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	b[0] |= 1
	return new(big.Int).SetBytes(b)
}
func loadVPNCA(dir string, create bool) (vpnIssuer, error) {
	var ca vpnIssuer
	file := filepath.Join(dir, "issuer.pem")
	data, e := os.ReadFile(file)
	if os.IsNotExist(e) && create {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return ca, err
		}
		now := time.Now()
		cert := &x509.Certificate{SerialNumber: vpnSerial(), Subject: pkix.Name{CommonName: "Classic VPN " + filepath.Base(dir)}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		raw, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
		if err != nil {
			return ca, err
		}
		data, err = vpnKeyPEM(key)
		if err != nil {
			return ca, err
		}
		data = append(data, vpnCertPEM(raw)...)
		if err = vpnWrite(dir, "issuer.pem", data); err != nil {
			return ca, err
		}
	} else if e != nil {
		return ca, e
	}
	bad := errors.New("invalid or expiring VPN issuer, restore private backup")
	keyBlock, rest := pem.Decode(data)
	certBlock, _ := pem.Decode(rest)
	if keyBlock == nil || certBlock == nil {
		return ca, bad
	}
	priv, e := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if e != nil {
		return ca, bad
	}
	key, ok := priv.(*ecdsa.PrivateKey)
	if !ok {
		return ca, bad
	}
	crt, e := x509.ParseCertificate(certBlock.Bytes)
	if e != nil || !crt.IsCA || !key.PublicKey.Equal(crt.PublicKey) || crt.CheckSignatureFrom(crt) != nil || time.Now().Before(crt.NotBefore) || time.Now().Add(24*time.Hour).After(crt.NotAfter) {
		return ca, bad
	}
	return vpnIssuer{key, crt}, nil
}

func (ca vpnIssuer) issue(name string, server bool) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	priv, err := vpnKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: vpnSerial(), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if leaf.NotAfter.After(ca.cert.NotAfter) {
		leaf.NotAfter = ca.cert.NotAfter
	}
	if server {
		leaf.DNSNames = []string{name}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		leaf.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, err
	}
	return vpnCertPEM(raw), priv, nil
}

// The CCD allowlist changes when the rotation token changes. No token, user
// password, or reusable client private key goes into status output.
func (ca vpnIssuer) clientCN(name, token string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write(ca.cert.Raw)
	mac.Write([]byte("classic-client\x00" + name))
	return fmt.Sprintf("client-%x", mac.Sum(nil)[:16])
}
func openVPNProto(i Instance, server bool) string {
	if i.Options["transport"] != "tcp" {
		return "udp4"
	}
	if server {
		return "tcp4-server"
	}
	return "tcp4-client"
}
func writeOpenVPN(i Instance, dir string, ca vpnIssuer, users map[string]string) error {
	cert, key, err := ca.issue(i.Options["host"], true)
	if err != nil {
		return err
	}
	if err = os.RemoveAll(filepath.Join(dir, "ccd")); err != nil {
		return err
	}
	if err = os.Mkdir(filepath.Join(dir, "ccd"), 0700); err != nil {
		return err
	}
	for name, token := range users {
		if err = vpnWrite(dir, "ccd/"+ca.clientCN(name, token), []byte("# allowed\n")); err != nil {
			return err
		}
	}
	_ = os.Remove(filepath.Join(dir, "clients.tsv"))
	config := fmt.Sprintf(`port %d
proto %s
dev tun
topology subnet
server %s 255.255.255.0
keepalive 10 60
persist-key
persist-tun
tls-version-min 1.2
verify-client-cert require
remote-cert-tls client
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
allow-compression no
client-config-dir ccd
ccd-exclusive
status clients.tsv 5
status-version 3
verb 1
<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
`, i.Port, openVPNProto(i, true), strings.TrimSuffix(vpnPool(i), "/24"), vpnCertPEM(ca.cert.Raw), cert, key)
	return vpnWrite(dir, "server.conf", []byte(config))
}

// HostVPNProfile returns a credential. It must only go to an authorized caller.
func (m *Manager) HostVPNProfile(name, username string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, ok := m.instances[name]
	if !ok || !hostVPN(i.Kind) || m.closed {
		return "", errors.New("unknown VPN instance")
	}
	users, e := vpnUsers(i)
	if e != nil || users[username] == "" {
		return "", errors.New("VPN user unavailable")
	}
	dir := filepath.Join(m.root, "data", name)
	ca, e := loadVPNCA(dir, false)
	if e != nil {
		return "", errors.New("start the instance before exporting credentials")
	}
	host := i.Options["host"]
	if i.Kind == "openvpn-server" {
		cert, key, e := ca.issue(ca.clientCN(username, users[username]), false)
		if e != nil {
			return "", e
		}
		return fmt.Sprintf(`client
dev tun
proto %s
remote %s %d
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name %s name
tls-version-min 1.2
allow-compression no
<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
`, openVPNProto(i, false), host, i.Port, host, vpnCertPEM(ca.cert.Raw), cert, key), nil
	}
	text := fmt.Sprintf("Server: %s\nUsername: %s\nPassword: %s\n", host, username, users[username])
	if useIKE(i) {
		text += "IKEv2 EAP-MSCHAPv2\nRemote ID: " + host + "\nCA:\n" + string(vpnCertPEM(ca.cert.Raw))
	}
	if useL2TP(i) {
		text += "L2TP/IPsec (MSCHAPv2)\nIPsec PSK: " + i.Options["psk"] + "\n"
	}
	return text, nil
}

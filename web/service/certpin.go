package service

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"time"
)

// CertHash is the pinnedPeerCertSha256 of a certificate given as a file or as PEM text.
func CertHash(certFile, certText string) (string, error) {
	data := []byte(certText)
	if certFile != "" {
		var err error
		if data, err = os.ReadFile(certFile); err != nil {
			return "", err
		}
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return "", errors.New("no certificate found")
		}
		if block.Type == "CERTIFICATE" { // the first one is the server's own
			sum := sha256.Sum256(block.Bytes)
			return hex.EncodeToString(sum[:]), nil
		}
	}
}

// CertPin returns the SHA-256 of the certificate a TLS server presents, in the hex form of
// pinnedPeerCertSha256. Nothing is verified: the admin is asking what the server sends.
func CertPin(address, port, serverName string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if serverName == "" {
		serverName = address
	}
	if blockPrivateEgress() {
		ip, err := publicDestination(ctx, address)
		if err != nil {
			return "", err
		}
		address = ip
	}
	dialer := tls.Dialer{Config: &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address, port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	// a successful TLS handshake always carries the server's certificate
	sum := sha256.Sum256(conn.(*tls.Conn).ConnectionState().PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}

// ConfiguredCertHash accepts pasted PEM or an existing panel, subscription
// or inbound leaf certificate. No filesystem probing for unknown paths.
func (s *SettingService) ConfiguredCertHash(file, text string) (string, error) {
	if file == "" {
		return CertHash("", text)
	}
	panel, err := s.GetCertFile()
	if err != nil {
		return "", err
	}
	sub, err := s.GetSubCertFile()
	if err != nil {
		return "", err
	}
	if panel == file || sub == file {
		return CertHash(file, "")
	}
	inbounds, err := (&InboundService{}).GetAllInbounds()
	if err != nil {
		return "", err
	}
	for _, in := range inbounds {
		for _, cert := range tlsCertificates(in.StreamSettings) {
			if (cert.Usage == "" || cert.Usage == "encipherment") && cert.CertificateFile == file {
				return CertHash(file, "")
			}
		}
	}
	return "", errors.New("only saved certificates can be read; save the inbound first or paste PEM")
}

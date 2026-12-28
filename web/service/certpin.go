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

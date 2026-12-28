package service

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"time"
)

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

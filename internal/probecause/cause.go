// Package probecause categorizes probe failures without exposing a destination.
package probecause

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
)

// Classify preserves the caller's stage when no more specific cause is observable.
func Classify(err error, stage string) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var network net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &cert):
		return "certificate"
	case errors.As(err, &record):
		return "tls"
	}
	return stage
}

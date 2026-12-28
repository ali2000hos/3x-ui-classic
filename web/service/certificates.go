package service

import (
	"crypto/tls"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

type streamCertificate struct {
	CertificateFile string   `json:"certificateFile"`
	KeyFile         string   `json:"keyFile"`
	Certificate     []string `json:"certificate"`
	Key             []string `json:"key"`
	Usage           string   `json:"usage"`
}

func tlsCertificates(stream string) []streamCertificate {
	var parsed struct {
		Security    string `json:"security"`
		TLSSettings struct {
			Certificates []streamCertificate `json:"certificates"`
		} `json:"tlsSettings"`
	}
	if json.Unmarshal([]byte(stream), &parsed) != nil || parsed.Security != "tls" {
		return nil
	}
	return parsed.TLSSettings.Certificates
}

// checkCertificates refuses a server certificate the core could not load: saved
// as it is, the core would not start again. Only changed certificates are
// checked, so an inbound whose files have since gone missing stays editable.
func checkCertificates(oldStream, newStream string) error {
	certificates := tlsCertificates(newStream)
	if reflect.DeepEqual(certificates, tlsCertificates(oldStream)) {
		return nil
	}
	for _, c := range certificates {
		if c.Usage != "" && c.Usage != "encipherment" {
			continue // authority certificates need no key
		}
		var err error
		if c.CertificateFile != "" || c.KeyFile != "" {
			_, err = tls.LoadX509KeyPair(c.CertificateFile, c.KeyFile)
		} else {
			_, err = tls.X509KeyPair([]byte(strings.Join(c.Certificate, "\n")), []byte(strings.Join(c.Key, "\n")))
		}
		if err != nil {
			return common.NewError("TLS certificate cannot be loaded:", err)
		}
	}
	return nil
}

package service

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

type streamCertificate struct {
	CertificateFile string   `json:"certificateFile"`
	KeyFile         string   `json:"keyFile"`
	Certificate     []string `json:"certificate"`
	Key             []string `json:"key"`
	Usage           string   `json:"usage"`
}

func tlsCertificates(stream string) []streamCertificate {
	_, certificates := streamTLS(stream)
	return certificates
}
func streamTLS(stream string) (string, []streamCertificate) {
	var parsed struct {
		Security    string `json:"security"`
		TLSSettings struct {
			ServerName   string              `json:"serverName"`
			Certificates []streamCertificate `json:"certificates"`
		} `json:"tlsSettings"`
	}
	if json.Unmarshal([]byte(stream), &parsed) != nil || parsed.Security != "tls" {
		return "", nil
	}
	return parsed.TLSSettings.ServerName, parsed.TLSSettings.Certificates
}

func certHost(name string) string {
	if h, _, e := net.SplitHostPort(name); e == nil {
		name = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(name, "[]"), "."))
}
func validLeaf(pair tls.Certificate, name string) (*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, errors.New("TLS certificate outside validity period")
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil, errors.New("TLS certificate does not permit server authentication")
	}
	if name != "" && leaf.VerifyHostname(certHost(name)) != nil {
		return nil, errors.New("TLS certificate SAN does not cover the configured name or IP")
	}
	return leaf, nil
}

// checkCertificates refuses a server certificate the core could not load: saved
// as it is, the core would not start again. Only changed certificates are
// checked, so an inbound whose files have since gone missing stays editable.
func checkCertificates(oldStream, newStream string) error {
	name, certificates := streamTLS(newStream)
	oldName, oldCerts := streamTLS(oldStream)
	if name == oldName && reflect.DeepEqual(certificates, oldCerts) {
		return nil
	}
	matched, checked := false, false
	for _, c := range certificates {
		if c.Usage != "" && c.Usage != "encipherment" {
			continue // authority certificates need no key
		}
		var pair tls.Certificate
		var err error
		if c.CertificateFile != "" || c.KeyFile != "" {
			pair, err = tls.LoadX509KeyPair(c.CertificateFile, c.KeyFile)
		} else {
			pair, err = tls.X509KeyPair([]byte(strings.Join(c.Certificate, "\n")), []byte(strings.Join(c.Key, "\n")))
		}
		if err != nil {
			return common.NewError("TLS certificate cannot be loaded:", err)
		}
		leaf, err := validLeaf(pair, "")
		if err != nil {
			return err
		}
		checked = true
		matched = matched || name == "" || leaf.VerifyHostname(certHost(name)) == nil
	}
	if checked && !matched {
		return errors.New("no TLS certificate SAN covers the configured name or IP")
	}
	return nil
}

type SharedCertificate struct {
	Name, CertificatePath, KeyPath string
	Dependents                     []int
}

func (s *SettingService) SharedCertificates(owner int) ([]SharedCertificate, error) {
	var pairs []SharedCertificate
	for _, p := range []struct {
		name      string
		cert, key func() (string, error)
	}{{"Panel", s.GetCertFile, s.GetKeyFile}, {"Subscription", s.GetSubCertFile, s.GetSubKeyFile}} {
		c, e := p.cert()
		if e != nil {
			return nil, e
		}
		k, e := p.key()
		if e != nil {
			return nil, e
		}
		if c != "" && k != "" {
			pairs = append(pairs, SharedCertificate{p.name, c, k, []int{}})
		}
	}
	if len(pairs) == 0 {
		return pairs, nil
	}
	err := configuredTLS(owner, func(in *model.Inbound, _, _, cert, key string) {
		for j, p := range pairs {
			if (cert != "" && filepath.Clean(cert) == filepath.Clean(p.CertificatePath) || key != "" && filepath.Clean(key) == filepath.Clean(p.KeyPath)) && !slices.Contains(p.Dependents, in.Id) {
				pairs[j].Dependents = append(pairs[j].Dependents, in.Id)
			}
		}
	})
	return pairs, err
}

func (s *SettingService) checkSharedCertificates(next *entity.AllSetting) error {
	pairs, err := s.SharedCertificates(0)
	if err != nil {
		return err
	}
	for _, p := range []struct {
		role, name, cert, key string
		getName               func() (string, error)
	}{{"Panel", next.WebDomain, next.WebCertFile, next.WebKeyFile, s.GetWebDomain}, {"Subscription", next.SubDomain, next.SubCertFile, next.SubKeyFile, s.GetSubDomain}} {
		if p.cert == "" && p.key == "" {
			continue
		}
		oldName, e := p.getName()
		if e != nil {
			return e
		}
		if p.name == oldName && slices.ContainsFunc(pairs, func(prev SharedCertificate) bool {
			return prev.Name == p.role && prev.CertificatePath == p.cert && prev.KeyPath == p.key
		}) {
			continue
		}
		pair, e := tls.LoadX509KeyPair(p.cert, p.key)
		if e != nil {
			return fmt.Errorf("%s TLS key pair cannot be loaded", p.role)
		}
		if _, e = validLeaf(pair, p.name); e != nil {
			return fmt.Errorf("%s: %w", p.role, e)
		}
	}
	return nil
}

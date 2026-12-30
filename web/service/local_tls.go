package service

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/mhsanaei/3x-ui/v2/localops"
)

// A listener keeps its own immutable key pair. A reload only changes future handshakes.
type localTLS struct {
	current         atomic.Pointer[tls.Certificate]
	previous        *tls.Certificate
	cert, key, name string
}

var localTLSMu sync.Mutex
var localListeners = map[string]*localTLS{}

func RegisterTLS(role, cert, key, name string, pair tls.Certificate) (*tls.Config, func()) {
	l := &localTLS{cert: cert, key: key, name: name}
	l.current.Store(&pair)
	localTLSMu.Lock()
	localListeners[role] = l
	localTLSMu.Unlock()
	return &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return l.current.Load(), nil }}, func() {
		localTLSMu.Lock()
		defer localTLSMu.Unlock()
		if localListeners[role] == l {
			delete(localListeners, role)
		}
	}
}

type TLSPreview struct {
	Active, Next, Token string
	Expires             int64
	Names               []string
	Dependents          []int
}

func LocalTLSAction(cmd localops.Command, owner int) (TLSPreview, error) {
	var out TLSPreview
	s := SettingService{}
	pairs, err := s.SharedCertificates(owner)
	if err != nil {
		return out, err
	}
	role := cmd.Target
	i := slices.IndexFunc(pairs, func(p SharedCertificate) bool { return p.Name == role })
	if i < 0 {
		return out, errors.New("no configured TLS pair")
	}
	p := pairs[i]
	name, err := s.GetWebDomain()
	if role == "Subscription" {
		name, err = s.GetSubDomain()
	}
	if err != nil {
		return out, err
	}
	localTLSMu.Lock()
	defer localTLSMu.Unlock()
	l := localListeners[role]
	if l == nil || l.cert != p.CertificatePath || l.key != p.KeyPath || l.name != name {
		return out, errors.New("no matching active TLS listener; check settings or restart")
	}
	rollback := cmd.Action == "tls-rollback-preview" || cmd.Action == "tls-rollback"
	next := l.previous
	if rollback {
		if next == nil {
			return out, errors.New("no previous certificate for this listener")
		}
	} else {
		pair, e := tls.LoadX509KeyPair(l.cert, l.key)
		if e != nil {
			return out, errors.New("cannot load renewed certificate and key")
		}
		next = &pair
	}
	leaf, err := validLeaf(*next, name)
	if err != nil {
		return out, err
	}
	active := l.current.Load()
	if name == "" {
		// Without a configured Host filter the renewed certificate must retain all public names.
		old, _ := x509.ParseCertificate(active.Certificate[0])
		if old == nil {
			return out, errors.New("configure the listener domain first")
		}
		for _, dns := range old.DNSNames {
			if !slices.Contains(leaf.DNSNames, dns) && leaf.VerifyHostname(dns) != nil {
				return out, errors.New("renewal removes a DNS name")
			}
		}
		for _, ip := range old.IPAddresses {
			if leaf.VerifyHostname(ip.String()) != nil {
				return out, errors.New("renewal removes an IP SAN")
			}
		}
	}
	out.Names = append(out.Names, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		out.Names = append(out.Names, ip.String())
	}
	out.Expires = leaf.NotAfter.Unix()
	out.Dependents = p.Dependents
	out.Active = fmt.Sprintf("%x", sha256.Sum256(active.Certificate[0]))
	out.Next = fmt.Sprintf("%x", sha256.Sum256(next.Certificate[0]))
	b, _ := json.Marshal([]any{role, rollback, name, p, active.Certificate, next.Certificate})
	out.Token = localops.Fingerprint(string(b))
	switch cmd.Action {
	case "tls-preview", "tls-rollback-preview":
		return out, nil
	case "tls-apply", "tls-rollback":
		if !cmd.Confirm || cmd.Token != out.Token {
			return out, errors.New("confirm a fresh TLS preview")
		}
	default:
		return out, errors.New("invalid TLS action")
	}
	if slices.EqualFunc(active.Certificate, next.Certificate, slices.Equal[[]byte]) {
		return out, errors.New("certificate already active")
	}
	l.previous = active
	l.current.Store(next)
	return out, nil
}

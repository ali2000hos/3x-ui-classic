package service

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/localops"
	"github.com/mhsanaei/3x-ui/v2/tuic"
)

func configuredTLS(owner int, visit func(in *model.Inbound, protocol, name, cert, key string)) error {
	var rows []model.Inbound
	q := database.GetDB().Select("id,protocol,enable,stream_settings,CASE WHEN protocol IN ? THEN settings ELSE '' END AS settings", []model.Protocol{model.SingBox, model.TUIC, model.TrustTunnel}).Order("id")
	if owner > 0 {
		q = q.Where("user_id=?", owner)
	}
	if err := q.Find(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		proto := string(r.Protocol)
		switch r.Protocol {
		case model.SingBox:
			var cfg singSettings
			if json.Unmarshal([]byte(r.Settings), &cfg) != nil {
				return fmt.Errorf("cannot inspect TLS for inbound %d", r.Id)
			}
			for _, group := range []string{"inbounds", "services"} {
				nodes, _ := cfg.Config[group].([]any)
				for _, node := range nodes {
					v, _ := node.(map[string]any)
					typ, _ := v["type"].(string)
					t, _ := v["tls"].(map[string]any)
					name, _ := t["server_name"].(string)
					cert, _ := t["certificate_path"].(string)
					key, _ := t["key_path"].(string)
					visit(&r, proto+"/"+typ, name, cert, key)
				}
			}
		case model.TrustTunnel:
			var v struct{ Hostname, Certificate, PrivateKey string }
			if json.Unmarshal([]byte(r.Settings), &v) == nil {
				visit(&r, proto, v.Hostname, v.Certificate, v.PrivateKey)
			}
		case model.TUIC:
			if v, ok := tuic.ConfiguredInstanceFromInbound(&r); ok {
				visit(&r, proto, v.SNI, v.Certificate, v.PrivateKey)
			}
		default:
			var stream struct {
				Network                                                           string
				WSSettings, XHTTPSettings, SplitHTTPSettings, HTTPUpgradeSettings struct {
					Host    string
					Headers struct{ Host string }
				}
				ExternalProxy []struct{ Dest string }
			}
			_ = json.Unmarshal([]byte(r.StreamSettings), &stream)
			name, cs := streamTLS(r.StreamSettings)
			if stream.Network != "" {
				proto += "/" + stream.Network
			}
			if len(cs) == 0 {
				visit(&r, proto, name, "", "")
			}
			for _, c := range cs {
				visit(&r, proto, name, c.CertificateFile, c.KeyFile)
			}
			var host string
			switch stream.Network {
			case "ws":
				host = stream.WSSettings.Host
				if host == "" {
					host = stream.WSSettings.Headers.Host
				}
			case "httpupgrade":
				host = stream.HTTPUpgradeSettings.Host
			case "xhttp":
				host = stream.XHTTPSettings.Host
			case "splithttp":
				host = stream.SplitHTTPSettings.Host
			}
			if host != "" && host != name {
				visit(&r, proto+" Host", host, "", "")
			}
			for _, v := range stream.ExternalProxy {
				visit(&r, proto+" external", v.Dest, "", "")
			}
		}
	}
	return nil
}

type DomainStatus struct {
	Domain       string
	Uses         []string
	InboundIDs   []int
	Certificates []localops.Certificate
	DNS          []string
	Monitor      *DomainDNS
	IsIP         bool
}

func inspectPublicCert(path, name string) localops.Certificate {
	c := localops.Certificate{Domain: name, Problem: "certificate unavailable"}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
		return c
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return c
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return c
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return c
	}
	c.Expires = leaf.NotAfter.Unix()
	switch {
	case leaf.VerifyHostname(name) != nil:
		c.Problem = "SAN mismatch"
	case time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter):
		c.Problem = "outside validity period"
	default:
		c.Problem = ""
	}
	return c
}

// Inventory is built from saved bindings only. A DNS request never opens a connection to the returned addresses.
func LocalDomains(ctx context.Context, owner int, check string) ([]*DomainStatus, error) {
	list, err := domainInventory(owner, check)
	if err != nil {
		return nil, err
	}
	if check != "" {
		d := list[0]
		if d.IsIP {
			d.DNS = []string{check}
			return list, nil
		}
		if err = observeDomain(ctx, owner, d, false); err != nil {
			return nil, err
		}
		return list, nil
	}
	book, err := loadDomainDNS(owner)
	if err != nil {
		return nil, err
	}
	for _, d := range list {
		d.Monitor = book[d.Domain]
	}
	return list, nil
}

func domainInventory(owner int, check string) ([]*DomainStatus, error) {
	saved, err := LocalHost().Read()
	if err != nil {
		return nil, err
	}
	items := map[string]*DomainStatus{}
	certs := map[string]bool{}
	add := func(name, label, file string) *DomainStatus {
		name = certHost(name)
		if net.ParseIP(name) == nil && !localops.ValidHost(name) {
			return nil
		}
		if check != "" && name != check {
			return nil
		}
		d := items[name]
		if d == nil {
			d = &DomainStatus{Domain: name, IsIP: net.ParseIP(name) != nil}
			items[name] = d
		}
		if !slices.Contains(d.Uses, label) {
			d.Uses = append(d.Uses, label)
		}
		if file != "" && !certs[name+"\x00"+file] {
			certs[name+"\x00"+file] = true
			c := inspectPublicCert(file, name)
			c.Domain = label
			d.Certificates = append(d.Certificates, c)
		}
		return d
	}
	if saved.Previous != nil {
		for _, site := range saved.Previous.Policy.Sites {
			add(site.Domain, "Nginx · rollback", "")
		}
	}
	routed := map[string][]string{}
	if saved.Active != nil {
		for _, site := range saved.Active.Policy.Sites {
			if !localops.ValidHost(site.Domain) {
				continue
			}
			for _, r := range site.Routes {
				routed[r.Target] = append(routed[r.Target], site.Domain)
				add(site.Domain, "Nginx · "+r.Target, "/etc/letsencrypt/live/"+site.Domain+"/fullchain.pem")
			}
		}
	}
	s := SettingService{}
	panel, e := s.GetWebDomain()
	if e != nil {
		return nil, e
	}
	sub, e := s.GetSubDomain()
	if e != nil {
		return nil, e
	}
	webCert, e := s.GetCertFile()
	if e != nil {
		return nil, e
	}
	subCert, e := s.GetSubCertFile()
	if e != nil {
		return nil, e
	}
	add(panel, "Panel", webCert)
	add(sub, "Subscription", subCert)
	for _, uri := range []struct {
		label string
		read  func() (string, error)
	}{{"Subscription URL", s.GetSubURI}, {"JSON", s.GetSubJsonURI}, {"Clash", s.GetSubClashURI}} {
		raw, e := uri.read()
		if e != nil {
			return nil, e
		}
		if u, e := url.Parse(raw); e == nil {
			add(u.Hostname(), uri.label, "")
		}
	}
	if err = configuredTLS(owner, func(in *model.Inbound, proto, name, cert, _ string) {
		label := fmt.Sprintf("#%d · %s", in.Id, proto)
		if !in.Enable {
			label += " (off)"
		}
		link := func(d *DomainStatus) {
			if d != nil && !slices.Contains(d.InboundIDs, in.Id) {
				d.InboundIDs = append(d.InboundIDs, in.Id)
			}
		}
		link(add(name, label, cert))
		target := fmt.Sprintf("in-%d", in.Id)
		for _, domain := range routed[target] {
			link(add(domain, label, ""))
		}
		delete(routed, target)
	}); err != nil {
		return nil, err
	}
	if check != "" {
		d := items[check]
		if d == nil {
			return nil, errors.New("choose a configured domain")
		}
		return []*DomainStatus{d}, nil
	}
	list := make([]*DomainStatus, 0, len(items))
	for _, d := range items {
		list = append(list, d)
	}
	slices.SortFunc(list, func(a, b *DomainStatus) int { return strings.Compare(a.Domain, b.Domain) })
	return list, nil
}

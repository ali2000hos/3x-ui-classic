package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/localops"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

func LocalHost() localops.Host { return localops.NewHost(config.GetDBFolderPath()) }
func LocalClient() *http.Client {
	c := externalClient(20 * time.Second)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}
func localRouteListener(s string) bool {
	return s == "" || s == "127.0.0.1" || s == "0.0.0.0" || s == "::" || s == "localhost"
}
func LocalTargets() ([]localops.Target, error) {
	s := &SettingService{}
	all := []localops.Target{}
	add := func(id, label, path, proto, host, listen string, port int, secure bool) {
		if localops.ValidPath(path) && port > 0 && port != 80 && port != 443 {
			all = append(all, localops.Target{ID: id, Label: label, Path: path, Protocol: proto, Domain: strings.ToLower(host), Port: port, TLS: secure, Exposed: listen != "127.0.0.1" && listen != "localhost"})
		}
	}
	if listen, e := s.GetListen(); e == nil && localRouteListener(listen) {
		port, _ := s.GetPort()
		path, _ := s.GetBasePath()
		cert, _ := s.GetCertFile()
		host, _ := s.GetWebDomain()
		add("panel", "Panel", path, "panel", host, listen, port, cert != "")
	}
	on, _ := s.GetSubEnable()
	if listen, e := s.GetSubListen(); on && e == nil && localRouteListener(listen) {
		port, _ := s.GetSubPort()
		path, _ := s.GetSubPath()
		cert, _ := s.GetSubCertFile()
		host, _ := s.GetSubDomain()
		add("subscription", "Subscription", path, "subscription", host, listen, port, cert != "")
		var jsonPath string
		if yes, _ := s.GetSubJsonEnable(); yes {
			jsonPath, _ = s.GetSubJsonPath()
			add("json", "JSON", jsonPath, "subscription", host, listen, port, cert != "")
		}
		if yes, _ := s.GetSubClashEnable(); yes {
			p, _ := s.GetSubClashPath()
			add("clash", "Clash", p, "subscription", host, listen, port, cert != "")
			legacy, _ := s.GetSubClashLegacyPath()
			if strings.HasSuffix(legacy, "/") && !entity.PathsOverlap(legacy, "/assets/", path, jsonPath, p) {
				add("clash-legacy", "Clash Legacy", legacy, "subscription", host, listen, port, cert != "")
			}
		}
	}
	var rows []model.Inbound
	if e := database.GetDB().Select("id,remark,listen,port,stream_settings,protocol").Where("enable = ?", true).Find(&rows).Error; e != nil {
		return nil, e
	}
	for _, i := range rows {
		if !localRouteListener(i.Listen) || i.Protocol == model.SingBox || i.Protocol == model.TrustTunnel || i.Protocol == model.Mieru || i.Protocol == model.MTProto || i.Protocol == model.AmneziaWG || i.Protocol == model.TUIC {
			continue
		}
		path, proto, secure := localInboundRoute(i.StreamSettings)
		add(fmt.Sprintf("in-%d", i.Id), i.Remark, path, proto, "", i.Listen, i.Port, secure)
	}
	return all, nil
}

// Match the path as Xray's listener sees it. Query parameters never belong to
// an Nginx location. WS and HTTPUpgrade consume only their early-data setting.
func localInboundRoute(raw string) (string, string, bool) {
	var v struct {
		Network, Security                              string
		WSSettings, HTTPUpgradeSettings, XHTTPSettings struct {
			Path                string
			AcceptProxyProtocol bool
		}
		GRPCSettings struct{ ServiceName string }
	}
	if json.Unmarshal([]byte(raw), &v) != nil || v.Security != "" && v.Security != "none" && v.Security != "tls" {
		return "", "", false
	}
	var path string
	switch v.Network {
	case "ws", "httpupgrade":
		opt := v.WSSettings
		if v.Network == "httpupgrade" {
			opt = v.HTTPUpgradeSettings
		}
		if opt.AcceptProxyProtocol {
			return "", "", false
		}
		var query string
		var found bool
		path, query, found = strings.Cut(opt.Path, "?")
		if found {
			q, err := url.ParseQuery(query)
			if err != nil || len(q) != 1 || len(q["ed"]) != 1 {
				return "", "", false
			}
			if _, err := strconv.ParseUint(q.Get("ed"), 10, 32); err != nil {
				return "", "", false
			}
		}
	case "xhttp":
		path, _, _ = strings.Cut(v.XHTTPSettings.Path, "?")
	case "grpc":
		service := v.GRPCSettings.ServiceName
		if strings.HasPrefix(service, "/") {
			// Custom /service/method|multiMethod paths share a service prefix.
			idx := strings.LastIndexByte(service, '/')
			if idx < 1 || idx == len(service)-1 {
				return "", "", false
			}
			path = service[:idx+1]
		} else {
			if service == "" || strings.Contains(service, "/") {
				return "", "", false
			}
			path = "/" + service + "/"
		}
	default:
		return "", "", false
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if !localops.ValidPath(path) {
		return "", "", false
	}
	return path, v.Network, v.Security == "tls"
}

func LocalBackups() {
	if e := LocalHost().BackupTick(time.Now(), database.Snapshot); e != nil {
		logger.Warning("scheduled local backup: ", e)
	}
}
func LocalMaintenance(ctx context.Context) {
	if st, e := LocalHost().Read(); e != nil || st.Active == nil {
		return
	}
	t, e := LocalTargets()
	if e == nil {
		e = LocalHost().Maintenance(ctx, t, LocalClient(), time.Now())
	}
	if e != nil {
		logger.Warning("local Nginx maintenance: ", e)
	}
}

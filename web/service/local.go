package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/localops"
	"github.com/mhsanaei/3x-ui/v2/logger"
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
	add := func(id, label, path, proto, host string, port int, secure bool) {
		if localops.ValidPath(path) && port > 0 && port != 80 && port != 443 {
			all = append(all, localops.Target{ID: id, Label: label, Path: path, Protocol: proto, Domain: strings.ToLower(host), Port: port, TLS: secure})
		}
	}
	if listen, e := s.GetListen(); e == nil && localRouteListener(listen) {
		port, _ := s.GetPort()
		path, _ := s.GetBasePath()
		cert, _ := s.GetCertFile()
		host, _ := s.GetWebDomain()
		add("panel", "Panel", path, "panel", host, port, cert != "")
	}
	on, _ := s.GetSubEnable()
	if listen, e := s.GetSubListen(); on && e == nil && localRouteListener(listen) {
		port, _ := s.GetSubPort()
		path, _ := s.GetSubPath()
		cert, _ := s.GetSubCertFile()
		host, _ := s.GetSubDomain()
		add("subscription", "Subscription", path, "subscription", host, port, cert != "")
		if yes, _ := s.GetSubJsonEnable(); yes {
			p, _ := s.GetSubJsonPath()
			add("json", "JSON", p, "subscription", host, port, cert != "")
		}
		if yes, _ := s.GetSubClashEnable(); yes {
			p, _ := s.GetSubClashPath()
			add("clash", "Clash", p, "subscription", host, port, cert != "")
		}
	}
	var rows []model.Inbound
	if e := database.GetDB().Select("id,remark,listen,port,stream_settings,protocol").Where("enable = ?", true).Find(&rows).Error; e != nil {
		return nil, e
	}
	for _, i := range rows {
		if !localRouteListener(i.Listen) || i.Protocol == model.MTProto || i.Protocol == model.AmneziaWG || i.Protocol == model.TUIC {
			continue
		}
		var v struct {
			Network, Security                              string
			WSSettings, HTTPUpgradeSettings, XHTTPSettings struct{ Path string }
			GRPCSettings                                   struct{ ServiceName string }
		}
		if json.Unmarshal([]byte(i.StreamSettings), &v) != nil || v.Security != "" && v.Security != "none" && v.Security != "tls" {
			continue
		}
		var path string
		switch v.Network {
		case "ws":
			path = v.WSSettings.Path
		case "httpupgrade":
			path = v.HTTPUpgradeSettings.Path
		case "xhttp":
			path = v.XHTTPSettings.Path
		case "grpc":
			path = "/" + strings.Trim(v.GRPCSettings.ServiceName, "/") + "/"
		default:
			continue
		}
		if path == "" {
			path = "/"
		}
		add(fmt.Sprintf("in-%d", i.Id), i.Remark, path, v.Network, "", i.Port, v.Security == "tls")
	}
	return all, nil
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

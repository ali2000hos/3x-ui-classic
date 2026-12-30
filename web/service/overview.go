package service

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/shirou/gopsutil/v4/net"
)

type interfaceTraffic struct {
	Name     string `json:"name"`
	Sent     uint64 `json:"sent"`
	Received uint64 `json:"received"`
}

type Overview struct {
	Interfaces     []interfaceTraffic `json:"interfaces,omitempty"`
	Clients        int                `json:"clients"`
	Online         int                `json:"online"`
	Expired        int                `json:"expired"`
	NearLimit      int                `json:"nearLimit"`
	Traffic24h     int64              `json:"traffic24h"`
	Inbounds       int64              `json:"inbounds"`
	CoresAvailable bool               `json:"coresAvailable"`
	Running        int                `json:"running"`
	Stopped        int                `json:"stopped"`
	Failed         int                `json:"failed"`
	Updates        int                `json:"updates"`
	VPN            int                `json:"vpn"`
	VPNRunning     int                `json:"vpnRunning"`
}

func (o *Overview) countInstances(s coremgr.Snapshot) {
	o.CoresAvailable = true
	for _, i := range s.Instances {
		if provider, _ := coremgr.ProviderOf(i.Instance); provider != "" {
			o.VPN++
			if i.Running {
				o.VPNRunning++
			}
		}
		switch {
		case i.Running:
			o.Running++
		case i.Enabled && !s.Maintenance["all"] && !s.Maintenance[i.Kind]:
			o.Failed++
		default:
			o.Stopped++
		}
		// The catalog orders approved releases newest first. Ignore unknown versions.
		for _, c := range s.Cores {
			if c.Kind == i.Kind && slices.Index(c.Versions, i.Version) > 0 {
				o.Updates++
				break
			}
		}
	}
}

func PanelOverview(owner int) (Overview, error) {
	var o Overview
	db := database.GetDB()
	if e := db.Model(&model.Inbound{}).Where("user_id=?", owner).Count(&o.Inbounds).Error; e != nil {
		return o, e
	}
	now := time.Now()
	hour := now.Unix() / 3600
	if e := db.Model(&model.ProtocolHour{}).Where("user_id=? AND hour BETWEEN ? AND ?", owner, hour-23, hour).Select("COALESCE(SUM(bytes),0)").Scan(&o.Traffic24h).Error; e != nil {
		return o, e
	}
	var settings SettingService
	days, e := settings.GetExpireDiff()
	if e != nil {
		return o, e
	}
	gib, e := settings.GetTrafficDiff()
	if e != nil {
		return o, e
	}
	connected := map[string]bool{}
	for _, name := range (&InboundService{}).GetOnlineClients() {
		connected[name] = true
	}
	// Match inbound client counters without transferring credentials or client lists.
	rows, e := db.Raw(`SELECT t.email,t.enable,t.expiry_time,t.total,t.up+t.down,i.enable
 FROM client_traffics t JOIN inbounds i ON i.id=t.inbound_id WHERE i.user_id=?`, owner).Rows()
	if e != nil {
		return o, e
	}
	defer rows.Close()
	for rows.Next() {
		var email string
		var enabled, active bool
		var expiry, total, used int64
		if e = rows.Scan(&email, &enabled, &expiry, &total, &used, &active); e != nil {
			return o, e
		}
		o.Clients++
		if !active {
			continue
		}
		if enabled && connected[email] {
			o.Online++
		}
		if expiry > 0 && expiry <= now.UnixMilli() || total > 0 && used >= total {
			o.Expired++
		} else if expiry > 0 && expiry-now.UnixMilli() < int64(days)*86400000 || total > 0 && total-used < int64(gib)<<30 {
			o.NearLimit++
		}
	}
	if e = rows.Err(); e != nil {
		return o, e
	}
	if stats, err := net.IOCounters(true); err == nil {
		for _, nic := range stats {
			o.Interfaces = append(o.Interfaces, interfaceTraffic{nic.Name, nic.BytesSent, nic.BytesRecv})
		}
	}
	if r := activeCores.Load(); r != nil {
		o.countInstances(r.manager.Snapshot())
	}
	return o, nil
}

type NavigationItem struct {
	Index  int    `json:"index"`
	Tag    string `json:"tag,omitempty"`
	Domain string `json:"domain,omitempty"`
}

// Only labels and their original form indices can leave this endpoint.
func PanelNavigation(owner int) map[string][]NavigationItem {
	data := map[string][]NavigationItem{"outbounds": {}, "domains": {}}
	if raw, e := (&SettingService{}).GetXrayConfigTemplate(); e == nil {
		var cfg struct{ Outbounds []struct{ Tag string } }
		if json.Unmarshal([]byte(UnwrapXrayTemplateConfig(raw)), &cfg) == nil {
			for n, out := range cfg.Outbounds {
				if out.Tag == "" || len(out.Tag) > 128 || strings.ContainsAny(out.Tag, "@:/?=#\\") || strings.IndexFunc(out.Tag, unicode.IsControl) >= 0 {
					continue
				}
				data["outbounds"] = append(data["outbounds"], NavigationItem{Index: n, Tag: out.Tag})
			}
		}
	}
	if list, e := domainInventory(owner, ""); e == nil {
		for n, d := range list {
			data["domains"] = append(data["domains"], NavigationItem{Index: n, Domain: d.Domain})
		}
	}
	return data
}

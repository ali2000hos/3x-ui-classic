package service

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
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

type overviewClient struct {
	ID, InboundID, AccountID int
	Email                    string
	Enable, Active           bool
	ExpiryTime, Total, Used  int64
	person                   string `gorm:"-"`
}

// overviewClients reads the client counters without credentials and says which belong to one
// person: a shared account, else one subscription ID. The users page groups by the same rule.
func overviewClients(owner int) ([]overviewClient, error) {
	db := database.GetDB()
	var clients []overviewClient
	if e := db.Raw(`SELECT t.id,t.inbound_id,COALESCE(m.account_id,0) account_id,t.email,t.enable,i.enable active,t.expiry_time,t.total,t.up+t.down used
 FROM client_traffics t JOIN inbounds i ON i.id=t.inbound_id LEFT JOIN account_members m ON m.traffic_id=t.id WHERE i.user_id=? ORDER BY t.inbound_id,t.id`, owner).Scan(&clients).Error; e != nil {
		return nil, e
	}
	var inbounds []struct {
		ID       int
		Settings string
	}
	if e := db.Model(&model.Inbound{}).Select("id,settings").Where("user_id=?", owner).Scan(&inbounds).Error; e != nil {
		return nil, e
	}
	type client struct {
		inbound int
		email   string
	}
	subs := map[client]string{}
	for _, in := range inbounds {
		var settings struct{ Clients []*accountUser }
		// like GetClients: one field of a wrong type must not hide the other clients
		_ = json.Unmarshal([]byte(in.Settings), &settings)
		for _, c := range settings.Clients {
			if c != nil {
				subs[client{in.ID, c.Email}] = c.SubID
			}
		}
	}
	joined := map[string]int{}
	for _, c := range clients {
		if sub := subs[client{c.InboundID, c.Email}]; sub != "" && c.AccountID != 0 && joined[sub] == 0 {
			joined[sub] = c.AccountID
		}
	}
	for i := range clients {
		c := &clients[i]
		sub := subs[client{c.InboundID, c.Email}]
		account := cmp.Or(c.AccountID, joined[sub])
		switch {
		case account != 0:
			c.person = "account:" + strconv.Itoa(account)
		case sub != "":
			c.person = "sub:" + sub
		default:
			c.person = strconv.Itoa(c.ID)
		}
	}
	return clients, nil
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
	clients, e := overviewClients(owner)
	if e != nil {
		return o, e
	}
	people, online, expired, near := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, c := range clients {
		people[c.person] = true
		if !c.Active {
			continue
		}
		if c.Enable && connected[c.Email] {
			online[c.person] = true
		}
		if c.ExpiryTime > 0 && c.ExpiryTime <= now.UnixMilli() || c.Total > 0 && c.Used >= c.Total {
			expired[c.person] = true
		} else if c.ExpiryTime > 0 && c.ExpiryTime-now.UnixMilli() < int64(days)*86400000 || c.Total > 0 && c.Total-c.Used < int64(gib)<<30 {
			near[c.person] = true
		}
	}
	// a person can be in both of the last two, like on the inbounds page
	o.Clients, o.Online, o.Expired, o.NearLimit = len(people), len(online), len(expired), len(near)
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

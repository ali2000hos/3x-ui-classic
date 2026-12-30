package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mymmrac/telego"
	tu "github.com/mymmrac/telego/telegoutil"
)

type CoreSnapshot struct {
	UDPMethods               map[string][]string
	WindscribeLogin          bool
	WindscribeSessionLogin   bool
	WindscribeWireGuardLogin bool
	WSNet                    coremgr.WSNetStatus
	ProtonLogin              bool
	BrowserLogins            []string
	Providers                []coremgr.VPNProvider
	coremgr.Snapshot
	Connection   coremgr.ConnectionSnapshot
	Certificates []SharedCertificate
}

func CoreStatus() (CoreSnapshot, error) {
	r := activeCores.Load()
	if r == nil {
		return CoreSnapshot{}, errCoresUnavailable
	}
	ws, available := r.manager.WSNetStatus()
	udp := map[string][]string{}
	for _, p := range coremgr.Providers() {
		for _, method := range p.Methods {
			if coremgr.ProviderUDP(p.ID, method) {
				udp[p.ID] = append(udp[p.ID], method)
			}
		}
	}
	return CoreSnapshot{UDPMethods: udp, ProtonLogin: true, BrowserLogins: []string{"nord", "surfshark"}, WSNet: ws, WindscribeLogin: available, WindscribeSessionLogin: r.manager.WindscribeSessionAvailable(), WindscribeWireGuardLogin: r.manager.WindscribeWireGuardLoginAvailable(), Providers: coremgr.Providers(), Snapshot: r.manager.Snapshot(), Connection: r.connection.Snapshot()}, nil
}

func configureConnection(next *coremgr.ConnectionConfig) error {
	if next == nil {
		return errors.New("connection settings required")
	}
	coreLifecycle.Lock()
	defer coreLifecycle.Unlock()
	r := activeCores.Load()
	if r == nil {
		return errCoresUnavailable
	}
	status := r.connection.Snapshot()
	current := status.Config
	if current.Enabled != next.Enabled || status.Error != "" || (current.Enabled && current.Port != next.Port) {
		tpl, err := (&SettingService{}).GetXrayConfigTemplate()
		if err != nil {
			return err
		}
		if err = checkConnectionOutbound(tpl, *next); err != nil {
			return err
		}
		// saved is not enough: the core may still run with the outbound
		if core := currentCore(); current.Enabled && core != nil && core.IsRunning() && core.GetConfig() != nil {
			if checkConnectionOutbound(fmt.Sprintf(`{"outbounds":%s}`, core.GetConfig().OutboundConfigs), *next) != nil {
				return errors.New("Xray still uses smart-connection: apply the saved changes or restart Xray first")
			}
		}
	}
	return r.connection.Configure(*next)
}

func checkConnectionOutbound(tpl string, cfg coremgr.ConnectionConfig) error {
	var obj struct {
		Outbounds []struct {
			Tag, Protocol string
			Settings      json.RawMessage
		}
	}
	if err := json.Unmarshal([]byte(UnwrapXrayTemplateConfig(tpl)), &obj); err != nil {
		return err
	}
	for _, o := range obj.Outbounds {
		if o.Tag != "smart-connection" {
			continue
		}
		// The panel writes the address flat, older templates have it in servers.
		type peer struct {
			Address string
			Port    int
		}
		var settings struct {
			peer
			Servers []peer
		}
		err := json.Unmarshal(o.Settings, &settings)
		if settings.Servers == nil {
			settings.Servers = []peer{settings.peer}
		} else if settings.peer != (peer{}) {
			settings.Servers = nil
		}
		if err != nil || !cfg.Enabled || o.Protocol != "socks" || len(settings.Servers) != 1 || settings.Servers[0] != (peer{"127.0.0.1", cfg.Port}) {
			return errors.New("remove the smart-connection outbound from Xray and save before changing the listener")
		}
	}
	return nil
}

// Capture the active bot, admin IDs and forum topics together. A slow Telegram
// call must neither hold the bot lock nor delay a routing change.
func connectionNotice(from, to, reason string) {
	if from == to {
		return
	}
	tgBotMutex.Lock()
	if !isRunning || bot == nil || len(adminIds) == 0 {
		tgBotMutex.Unlock()
		return
	}
	client := bot
	messages := make([]telego.SendMessageParams, 0, len(adminIds))
	for _, id := range adminIds {
		messages = append(messages, telego.SendMessageParams{ChatID: tu.ID(id), MessageThreadID: adminTopics[id], Text: fmt.Sprintf("3X-UI · Core Manager\n%s → %s\n%s", from, to, reason)})
	}
	tgBotMutex.Unlock()
	if !allowNotify("telegram/smart-connection", EventOutbound, time.Now()) {
		return
	}
	select {
	case notifySlots <- struct{}{}:
		go func() {
			defer func() { <-notifySlots }()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			for i := range messages {
				if _, err := client.SendMessage(ctx, &messages[i]); err != nil {
					logger.Warning("Core Manager Telegram notification failed")
				}
				if ctx.Err() != nil {
					return
				}
			}
		}()
	default:
		logger.Warning("Core Manager Telegram notification queue full")
	}
}

// ConnectionQuality intentionally omits names, endpoints, events and DNS answers.
func ConnectionQuality(ctx context.Context, owner int) map[string]any {
	report := map[string]any{"dns": LocalDNSQuality(owner)}
	if r := activeCores.Load(); r != nil {
		report["vpn"] = r.manager.VPNQuality()
		report["routes"] = routeQuality(r.connection.Snapshot())
		rows := r.manager.GostStats(ctx)
		if len(rows) > 0 {
			var active, failed, requests uint64
			for _, row := range rows {
				if !row.Available {
					failed++
					continue
				}
				active += row.Active
				requests += row.Requests
			}
			report["gost"] = map[string]uint64{"active": active, "unavailable": failed, "requests": requests}
		}
	}
	return report
}

func routeQuality(s coremgr.ConnectionSnapshot) map[string]int64 {
	q := map[string]int64{"checked": 0, "healthy": 0, "success": 0, "latency": 0, "speed": 0, "lastSwitch": s.LastSwitch}
	for _, r := range s.Stats {
		if r.Checked == 0 {
			continue
		}
		q["last"] = max(q["last"], r.Checked)
		q["checked"]++
		q["success"] += int64(r.SuccessRate)
		if r.Healthy {
			q["healthy"]++
			q["latency"] += r.LatencyMS
			q["speed"] += r.SpeedBPS
		}
	}
	q["success"] /= max(1, q["checked"])
	q["latency"] /= max(1, q["healthy"])
	q["speed"] /= max(1, q["healthy"])
	return q
}

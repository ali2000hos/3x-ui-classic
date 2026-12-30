package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

type coreRuntime struct {
	manager    *coremgr.Manager
	connection *coremgr.ConnectionManager
}

var activeCores atomic.Pointer[coreRuntime]
var coreLifecycle sync.Mutex
var errCoresUnavailable = errors.New("core manager unavailable; check local instance file and panel logs")

func OpenCores() error {
	coreLifecycle.Lock()
	defer coreLifecycle.Unlock()
	m, err := coremgr.New(filepath.Join(config.GetDBFolderPath(), "cores"))
	if err != nil {
		return err
	}
	m.SetProviderCatalogClient(providerClient())
	stopCoresLocked()
	m.Tick()
	cm, err := coremgr.NewConnectionManager(m, connectionNotice)
	if err != nil {
		if cm == nil {
			m.Close()
			return err
		}
		logger.Warning("Smart connection unavailable, check Core Manager settings")
	}
	activeCores.Store(&coreRuntime{m, cm})
	return nil
}

func stopCoresLocked() {
	if old := activeCores.Swap(nil); old != nil {
		old.manager.Close()
	}
}

func StopCores() {
	coreLifecycle.Lock()
	defer coreLifecycle.Unlock()
	stopCoresLocked()
}

func planNotice(name string) {
	connectionNotice(name, "Sign-in required", "VPN server list sync paused. Sign out and authorize again.")
}

func CheckCores() {
	if r := activeCores.Load(); r != nil {
		r.manager.Tick()
		r.manager.SyncDuePlans(planNotice)
	}
}

func Cores() (*coremgr.Manager, error) {
	r := activeCores.Load()
	if r == nil {
		return nil, errCoresUnavailable
	}
	return r.manager, nil
}

// ErrPanelTarget refuses to publish the panel through a DNS tunnel, which has no login.
var ErrPanelTarget = errors.New("a DNS tunnel cannot lead to a port of the panel itself")

// refusePanelTarget checks the local port a DNS tunnel server hands its visitors to.
func refusePanelTarget(i coremgr.Instance) error {
	target, err := strconv.Atoi(strings.TrimSpace(i.Options["targetPort"]))
	if err != nil {
		return nil // no DNS server, or refused by its own check
	}
	var s SettingService
	port, err := s.GetPort()
	if err != nil {
		return err
	}
	subPort, err := s.GetSubPort()
	if err != nil {
		return err
	}
	if on, err := s.GetSubEnable(); err == nil && !on {
		subPort = 0
	}
	template, err := s.GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	fromEnv, _ := strconv.Atoi(os.Getenv("XUI_PORT")) // where a container's panel listens instead
	ports := []int{port, fromEnv, subPort, apiPortOf(template)}
	var parsed struct{ API, Metrics struct{ Listen string } }
	_ = json.Unmarshal([]byte(template), &parsed)
	for _, address := range []string{parsed.API.Listen, parsed.Metrics.Listen, panelEgressAddress()} {
		if _, port, err := net.SplitHostPort(address); err == nil {
			n, _ := strconv.Atoi(port)
			ports = append(ports, n)
		}
	}
	if slices.Contains(ports, target) {
		return ErrPanelTarget
	}
	return nil
}

type CoreCommand struct {
	Login                         *coremgr.ProviderLogin
	Access                        *ProviderAccess
	Inbound                       model.Inbound
	Source, Email, FlowID, Format string
	Connection                    *coremgr.ConnectionConfig
	Action                        string
	Instance                      coremgr.Instance
	Confirm                       bool
}

func (cmd CoreCommand) Run(ctx context.Context) (string, error) {
	m, err := Cores()
	if err != nil {
		return "", err
	}
	i := cmd.Instance
	if cmd.Action == "wsnetInstall" || cmd.Action == "wsnetRollback" {
		if !cmd.Confirm || i.Kind != "wsnet" {
			return "", errors.New("confirm Windscribe login helper change")
		}
		return "", m.ChangeWSNet(ctx, i.Version, cmd.Action == "wsnetRollback")
	}
	if cmd.Action == "providerRelays" || cmd.Action == "providerCreate" {
		return cmd.provision(ctx, m, providerClient())
	}
	switch cmd.Action {
	case "maintenanceOn", "maintenanceOff", "telegram", "connection", "install", "uninstall", "delete", "switch", "rollback", "apply", "removeRules":
		if !cmd.Confirm {
			return "", errors.New("confirmation required")
		}
	}
	switch cmd.Action {
	case "maintenanceOn", "maintenanceOff":
		if err := m.SetMaintenance(i.Kind, cmd.Action == "maintenanceOn"); err != nil {
			return "", err
		}
		ReconcileTUIC()
		ReconcileMTProto()
		ReconcileSing()
		if cmd.Action == "maintenanceOff" {
			m.Tick()
		}
		if i.Kind == "all" || i.Kind == "xray" {
			x := XrayService{}
			if m.Maintenance("xray") {
				if x.IsXrayRunning() {
					return "", x.StopXray()
				}
			} else if !x.IsXrayRunning() {
				return "", x.RestartXray(true)
			}
		}
		return "", nil
	case "telegram":
		if err := m.SelectTelegram(i.Version); err != nil {
			return "", err
		}
		ReconcileMTProto()
		return "", nil
	case "connection":
		return "", configureConnection(cmd.Connection)
	case "install", "uninstall":
		client := panelHTTPClient(5 * time.Minute)
		client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
			if len(via) > 4 || r.URL.Scheme != "https" {
				return errors.New("invalid release redirect")
			}
			return nil
		}
		return "", m.Install(ctx, i.Kind, i.Version, client, cmd.Action == "uninstall")
	case "hostProfile":
		return m.HostVPNProfile(i.Name, i.Options["username"])
	case "hostStatus":
		report, e := m.HostVPNStatus(i.Name)
		if e != nil {
			return "", e
		}
		data, e := json.Marshal(report)
		return string(data), e
	case "gostPreview":
		return m.GostPreview(i)
	case "dnsHealth":
		return m.TestDNS(ctx, i.Name, i.Options["probe"])
	case "test":
		return m.Test(ctx, i.Name)
	case "create":
		if err := refusePanelTarget(i); err != nil {
			return "", err
		}
	case "delete", "edit":
		if cmd.Action == "edit" {
			if err := refusePanelTarget(i); err != nil {
				return "", err
			}
		}
		inboundWrites.Lock()
		defer inboundWrites.Unlock()
		if err := checkInboundVPNUse(m, cmd.Action, i); err != nil {
			return "", err
		}
		if port, _ := m.SingTorPort(i.Name); port != 0 && cmd.Action == "delete" {
			if err := checkSingTorUse(i.Name); err != nil {
				return "", err
			}
		}
		tpl, err := (&SettingService{}).GetXrayConfigTemplate()
		if err != nil {
			return "", err
		}
		var obj struct{ Outbounds []struct{ Tag string } }
		if err = json.Unmarshal([]byte(UnwrapXrayTemplateConfig(tpl)), &obj); err != nil {
			return "", err
		}
		for _, out := range obj.Outbounds {
			if out.Tag == "core-"+i.Name && (cmd.Action == "delete" || !m.IsProxy(i)) {
				return "", errors.New("remove the managed outbound from Xray and save before changing it")
			}
		}
	}
	return m.ConfirmedAction(cmd.Action, i, cmd.Confirm)
}

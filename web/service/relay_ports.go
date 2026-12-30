package service

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgnet"
	"github.com/mhsanaei/3x-ui/v2/tuic"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm"
)

// relayPorts holds the loopback port on which Xray takes each TUIC and AmneziaWG inbound's
// traffic from the panel. The core's config and the panel's listeners both read it here. A
// port stays with its inbound for as long as a core runs that may be listening on it.
var relayPorts struct {
	sync.Mutex
	db   *gorm.DB
	held map[int]int
}

// releaseRelayPorts lets the next config choose again. Only for a core that is not running.
func releaseRelayPorts() {
	relayPorts.Lock()
	defer relayPorts.Unlock()
	relayPorts.held = nil
}

// dropRelayPort frees the port of a deleted inbound.
func dropRelayPort(id int) {
	relayPorts.Lock()
	defer relayPorts.Unlock()
	delete(relayPorts.held, id)
}

// relayPortOwner returns the inbound whose relay has this port, or 0.
func relayPortOwner(port int) int {
	relayPorts.Lock()
	defer relayPorts.Unlock()
	if relayPorts.db == database.GetDB() {
		for id, held := range relayPorts.held {
			if held == port {
				return id
			}
		}
	}
	return 0
}

// relayPort returns the inbound's relay port, giving out ports first if it has none.
func relayPort(in *model.Inbound) (int, error) {
	relayPorts.Lock()
	defer relayPorts.Unlock()
	db := database.GetDB()
	if relayPorts.db != db {
		relayPorts.db, relayPorts.held = db, nil
	}
	if port := relayPorts.held[in.Id]; in.Id != 0 && inRelayWindow(in.Protocol, port) {
		return port, nil
	}
	var rows []*model.Inbound
	if err := db.Omit("ClientStats").Order("id").Find(&rows).Error; err != nil {
		return 0, err
	}
	// the caller's copy may be an edit that is not saved yet
	rows = append(slices.DeleteFunc(rows, func(row *model.Inbound) bool { return row.Id == in.Id }), in)
	ports := assignRelayPorts(rows, loopbackTaken(rows), relayPorts.held)
	if in.Id != 0 {
		relayPorts.held = ports
	}
	if port := ports[in.Id]; port != 0 {
		return port, nil
	}
	return 0, errors.New("no local relay port left for " + string(in.Protocol))
}

// hasRelay reports an inbound whose traffic the panel hands to Xray on a loopback port.
func hasRelay(in *model.Inbound) bool {
	if in.Protocol != model.AmneziaWG {
		return in.Protocol == model.TUIC
	}
	var settings struct{ Server struct{ KernelMode bool } }
	_ = json.Unmarshal([]byte(in.Settings), &settings)
	return !settings.Server.KernelMode
}

// relayWindow returns the port an id has always had and the range it is from.
func relayWindow(protocol model.Protocol, id int) (home, first, last int) {
	if protocol == model.AmneziaWG {
		return amneziawgnet.SOCKSPortForInbound(max(id, 1)), amneziawgnet.SOCKSBasePort + 1, 65535
	}
	return tuic.RelayPortForInbound(id), tuic.RelayBasePort + 1, tuic.RelayLastPort
}

// relayBits says what Xray opens on a relay port: SOCKS for AmneziaWG takes UDP as well.
func relayBits(port int) transportBits {
	if inRelayWindow(model.AmneziaWG, port) {
		return transportTCP | transportUDP
	}
	return transportTCP
}

func inRelayWindow(protocol model.Protocol, port int) bool {
	_, first, last := relayWindow(protocol, 1)
	return first <= port && port <= last
}

// assignRelayPorts gives every relay its own port. A port already held stays, then each
// inbound in use gets the port of its id unless something else listens there, and only
// those left over move to a free one.
func assignRelayPorts(rows []*model.Inbound, taken map[int]transportBits, held map[int]int) map[int]int {
	ports := map[int]int{}
	claim := func(in *model.Inbound, port int) bool {
		if taken[port]&relayBits(port) != 0 {
			return false
		}
		ports[in.Id] = port
		taken[port] |= relayBits(port)
		return true
	}
	var relays []*model.Inbound
	for _, in := range rows {
		if !hasRelay(in) {
			continue
		}
		if port := held[in.Id]; inRelayWindow(in.Protocol, port) {
			ports[in.Id] = port
			taken[port] |= relayBits(port)
		} else {
			relays = append(relays, in)
		}
	}
	slices.SortStableFunc(relays, func(a, b *model.Inbound) int {
		if a.Enable != b.Enable {
			if a.Enable {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Id, b.Id)
	})
	relays = slices.DeleteFunc(relays, func(in *model.Inbound) bool {
		home, _, _ := relayWindow(in.Protocol, in.Id)
		return claim(in, home)
	})
	for _, in := range relays {
		_, first, last := relayWindow(in.Protocol, in.Id)
		for port := first; port <= last && !claim(in, port); port++ {
		}
	}
	return ports
}

// loopbackSockets lists what an inbound itself opens where 127.0.0.1 reaches it.
func loopbackSockets(in *model.Inbound) map[int]transportBits {
	ports := map[int]transportBits{}
	if listenOverlaps(bindAddr{listen: "127.0.0.1"}, inboundBind(in)) {
		ports[in.Port] = inboundTransports(in)
	}
	switch in.Protocol {
	case model.MTProto:
		if !in.OutsideXray() {
			ports[in.GenXrayInboundConfig().Port] |= transportTCP
		}
	case model.TrustTunnel:
		var cfg trustConfig
		_ = json.Unmarshal([]byte(in.Settings), &cfg)
		ports[cfg.MetricsPort] |= transportTCP
	case model.SingBox:
		if cfg, _, _, err := parseSingSettings(in.Settings); err == nil {
			ports[cfg.APIPort] |= transportTCP
			extra, _ := SingExtraPorts(in.Settings)
			for raw := range strings.SplitSeq(extra, ",") {
				port, _ := strconv.Atoi(raw)
				ports[port] |= transportTCP | transportUDP
			}
		}
	}
	return ports
}

// loopbackTaken collects the ports of everything else the panel starts or configures.
func loopbackTaken(rows []*model.Inbound) map[int]transportBits {
	taken := map[int]transportBits{}
	addInbound := func(in *model.Inbound) {
		for port, bits := range loopbackSockets(in) {
			taken[port] |= bits
		}
	}
	for _, in := range rows {
		if in.Enable {
			addInbound(in)
		}
	}

	settings := SettingService{}
	var template xray.Config
	if raw, err := settings.GetXrayConfigTemplate(); err == nil && json.Unmarshal([]byte(raw), &template) == nil {
		for _, in := range configSockets(&template) {
			addInbound(in)
		}
		var metrics struct{ Listen string }
		_ = json.Unmarshal(template.Metrics, &metrics)
		_, port, _ := net.SplitHostPort(strings.TrimSpace(metrics.Listen))
		number, _ := strconv.Atoi(port)
		taken[number] |= transportTCP
	}
	addHTTP := func(listen string, port int) {
		if listenOverlaps(bindAddr{listen: "127.0.0.1"}, bindAddr{listen: model.ListenHost(listen)}) {
			taken[port] |= transportTCP
		}
	}
	listen, _ := settings.GetListen()
	port, _ := settings.GetPort()
	addHTTP(listen, port)
	listen, _ = settings.GetSubListen()
	port, _ = settings.GetSubPort()
	addHTTP(listen, port)

	if r := activeCores.Load(); r != nil {
		for _, state := range r.manager.Snapshot().Instances {
			if state.Enabled {
				for _, port := range coremgr.InstancePorts(state.Instance) {
					taken[port] |= transportTCP | transportUDP
				}
			}
		}
		if smart := r.connection.Snapshot().Config; smart.Enabled {
			taken[smart.Port] |= transportTCP
		}
	}
	return taken
}

// checkRelayPorts refuses a listener on a port that a relay already has.
func checkRelayPorts(in *model.Inbound) error {
	for port, bits := range loopbackSockets(in) {
		// preflightListeners passes a relay itself, under its inbound's id
		if id := relayPortOwner(port); id != 0 && bits&relayBits(port) != 0 && (id != in.Id || hasRelay(in)) {
			return fmt.Errorf("local routing port %d is used by inbound #%d", port, id)
		}
	}
	return nil
}

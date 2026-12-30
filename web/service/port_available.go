package service

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Check only new sockets. Existing listeners belong to the running core
// and must stay open while a replacement config is validated.
func checkNewSocket(in *model.Inbound, owners []*model.Inbound) error {
	if !in.Enable || in.Port <= 0 || strings.HasPrefix(in.Listen, "/") || strings.HasPrefix(in.Listen, "@") {
		return nil
	}
	// a routed MTProto inbound also makes the core listen on a loopback port of its own
	if in.Protocol == model.MTProto && !in.OutsideXray() {
		bridge := in.GenXrayInboundConfig()
		if bridge.Port == in.Port {
			return fmt.Errorf("MTProto routing port must differ from listener port")
		}
		if !slices.ContainsFunc(owners, func(o *model.Inbound) bool { return o.Enable && o.GenXrayInboundConfig().Port == bridge.Port }) {
			listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(bridge.Port)))
			if err != nil {
				return fmt.Errorf("local routing port %d unavailable: %w", bridge.Port, err)
			}
			listener.Close()
		}
	}
	if err := checkRelayPorts(in); err != nil {
		return err
	}
	pending := inboundTransports(in)
	for _, owned := range owners {
		if owned.Enable && owned.Port == in.Port && listenOverlaps(inboundBind(owned), inboundBind(in)) {
			pending &^= inboundTransports(owned)
		}
	}
	address := net.JoinHostPort(strings.Trim(in.Listen, "[]"), strconv.Itoa(in.Port))
	if pending&transportTCP != 0 {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("TCP listener %s unavailable: %w", address, err)
		}
		listener.Close()
	}
	if pending&transportUDP != 0 {
		listener, err := net.ListenPacket("udp", address)
		if err != nil {
			return fmt.Errorf("UDP listener %s unavailable: %w", address, err)
		}
		listener.Close()
	}
	return nil
}

func configSockets(cfg *xray.Config) []*model.Inbound {
	var out []*model.Inbound
	for _, ib := range cfg.InboundConfigs {
		var listen string
		_ = json.Unmarshal(ib.Listen, &listen)
		out = append(out, &model.Inbound{Enable: true, Listen: listen, Port: ib.Port, Protocol: model.Protocol(ib.Protocol), Settings: string(ib.Settings), StreamSettings: string(ib.StreamSettings)})
	}
	return out
}

func preflightListeners(active, wanted *xray.Config) error {
	owners := configSockets(active)
	// Live additions can predate the next full restart. Only preflight a new
	// panel-managed port at save time, when the old record is still available.
	sockets := configSockets(wanted)
	for i, in := range sockets {
		if strings.HasPrefix(wanted.InboundConfigs[i].Tag, "inbound-") {
			continue
		}
		// a relay whose inbound was tagged by hand is alone on its port
		if !slices.ContainsFunc(sockets, func(o *model.Inbound) bool { return o != in && loopbackSockets(o)[in.Port] != 0 }) {
			in.Id = relayPortOwner(in.Port)
		}
		if err := checkNewSocket(in, owners); err != nil {
			return err
		}
	}
	return nil
}

// The panel's own requests (Xray releases, geo files, Telegram, Discord) can
// leave through one Xray outbound: the generated config gets a loopback SOCKS
// inbound routed to it, and those clients dial through that.
package service

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttpproxy"
)

const (
	panelEgressTag  = "panel-egress"
	panelEgressPort = 62790
)

// GetPanelOutbound returns the outbound or balancer tag for the panel's own requests, empty is direct.
func (s *SettingService) GetPanelOutbound() (string, error) {
	return s.getString("panelOutbound")
}

// injectPanelEgress adds the inbound and its rule when tag names an outbound or
// a balancer of this config. The stored template is never changed.
func injectPanelEgress(config *xray.Config, tag string, portFree func(address string) bool) {
	if tag == "" || slices.ContainsFunc(config.InboundConfigs, func(i xray.InboundConfig) bool { return i.Tag == panelEgressTag }) {
		return
	}
	routing := map[string]any{}
	if len(config.RouterConfig) > 0 {
		if err := json.Unmarshal(config.RouterConfig, &routing); err != nil {
			logger.Warning("panel outbound: unreadable routing section:", err)
			return
		}
		if routing == nil { // "routing": null
			routing = map[string]any{}
		}
	}
	target := ""
	var outbounds []struct{ Tag string }
	_ = json.Unmarshal(config.OutboundConfigs, &outbounds)
	for _, outbound := range outbounds {
		if outbound.Tag == tag {
			target = "outboundTag"
		}
	}
	balancers, _ := routing["balancers"].([]any)
	for _, b := range balancers {
		if balancer, _ := b.(map[string]any); balancer["tag"] == tag {
			target = "balancerTag"
		}
	}
	if target == "" {
		logger.Warningf("panel outbound [%s] does not exist, the panel connects directly", tag)
		return
	}
	name := tag
	if target == "outboundTag" {
		// a private webhook or Telegram server of the admin stays reachable
		name = openOutbound(config, tag)
	}
	rules, _ := routing["rules"].([]any)
	rule := map[string]any{"type": "field", "inboundTag": []any{panelEgressTag}, target: name}
	routing["rules"] = append([]any{rule}, rules...)
	data, err := json.Marshal(routing)
	if err != nil {
		logger.Warning("panel outbound:", err)
		return
	}
	config.RouterConfig = json_util.RawMessage(data)

	// a port held by another process would keep the whole core from starting
	port := panelEgressPort
	for slices.ContainsFunc(config.InboundConfigs, func(i xray.InboundConfig) bool { return i.Port == port }) ||
		!portFree(loopback(port)) {
		port++
	}
	config.InboundConfigs = append(config.InboundConfigs, xray.InboundConfig{
		Listen:   json_util.RawMessage(`"127.0.0.1"`),
		Port:     port,
		Protocol: "socks",
		Settings: json_util.RawMessage(`{"auth":"noauth","udp":false}`),
		Tag:      panelEgressTag,
	})
}

func loopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func canListen(address string) bool {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

// egressPortFree counts the running core's own bridge as free, so that the
// generated config stays the same from one build to the next.
func egressPortFree(address string) bool {
	return address == panelEgressAddress() || canListen(address)
}

// panelEgressAddress is the address of the bridge in the running core, empty
// when the setting is off or the core does not serve it.
func panelEgressAddress() string {
	var s SettingService
	if tag, err := s.GetPanelOutbound(); err != nil || tag == "" {
		return ""
	}
	process := currentCore()
	if process == nil || !process.IsRunning() || process.GetConfig() == nil {
		return ""
	}
	for _, inbound := range process.GetConfig().InboundConfigs {
		if inbound.Tag == panelEgressTag {
			return loopback(inbound.Port)
		}
	}
	return ""
}

// egressTransport looks the bridge up for every request, the core may start late.
var egressTransport = func() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = func(r *http.Request) (*url.URL, error) {
		if address := panelEgressAddress(); address != "" {
			return &url.URL{Scheme: "socks5", Host: address}, nil
		}
		return http.ProxyFromEnvironment(r)
	}
	return transport
}()

// panelHTTPClient is for the panel's own requests to the outside.
func panelHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: externalTransport(egressTransport)}
}

var (
	bridgeDialMu      sync.Mutex
	bridgeDialAddress string
	bridgeDial        fasthttp.DialFunc
)

// bridgeDialer keeps one dialer per bridge address: every new one leaves a
// goroutine behind that never stops.
func bridgeDialer(bridge string) fasthttp.DialFunc {
	bridgeDialMu.Lock()
	defer bridgeDialMu.Unlock()
	if bridgeDial == nil || bridgeDialAddress != bridge {
		// without the scheme the dialer would speak HTTP CONNECT
		bridgeDialAddress, bridgeDial = bridge, fasthttpproxy.FasthttpSocksDialer("socks5://"+bridge)
	}
	return bridgeDial
}

// panelEgressDial is the same choice for the Telegram client.
func panelEgressDial(address string) (net.Conn, error) {
	if blockPrivateEgress() {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ip, err := publicDestination(ctx, host)
		if err != nil {
			return nil, err
		}
		address = net.JoinHostPort(ip, port)
	}
	if bridge := panelEgressAddress(); bridge != "" {
		return bridgeDialer(bridge)(address)
	}
	return fasthttp.Dial(address)
}

package service

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestPrivateDNSServer(t *testing.T) {
	for _, c := range []struct {
		entry any
		want  string
		port  int
	}{
		{"192.168.1.1", "192.168.1.1", 53},
		{map[string]any{"address": "10.0.0.2", "port": 5353.0}, "10.0.0.2", 5353},
		{"https://172.16.0.1/dns-query", "172.16.0.1", 443},
		{map[string]any{"address": "https://10.0.0.2:8443/dns-query", "port": 53.0}, "10.0.0.2", 8443},
		{"tcp://[fd00::1]:5300", "fd00::1", 5300},
		{"https+local://10.0.0.2/dns-query", "", 0},
		{"1.1.1.1", "", 0},
		{"localhost", "", 0},
	} {
		ip, port, ok := privateDNSServer(c.entry)
		if ok != (c.want != "") || ip != c.want || port != c.port {
			t.Error(c.entry, ip, port, ok)
		}
	}
}

func TestAllowPrivateDNS(t *testing.T) {
	config := func(dns string) *xray.Config {
		return &xray.Config{
			DNSConfig:       []byte(dns),
			OutboundConfigs: []byte(`[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}]`),
			RouterConfig:    []byte(`{"rules":[{"type":"field","outboundTag":"blocked","ip":["geoip:private"]}]}`),
		}
	}
	untagged := config(`{"servers":["192.168.1.1"]}`)
	allowPrivateDNS(untagged)
	rules := string(untagged.RouterConfig)
	if !strings.Contains(string(untagged.DNSConfig), `"tag":"dns-internal"`) ||
		!strings.HasPrefix(rules, `{"rules":[{"inboundTag":["dns-internal"],"ip":["192.168.1.1"],"outboundTag":"direct","port":"53"`) {
		t.Error(string(untagged.DNSConfig), rules)
	}
	// a direct outbound that blocks private addresses itself: only the core's DNS gets a way past it
	guarded := config(`{"servers":["192.168.1.1"]}`)
	guarded.OutboundConfigs = []byte(`[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP","firewall":[{"action":"block","ip":["geoip:private"]}]}}]`)
	allowPrivateDNS(guarded)
	if list := string(guarded.OutboundConfigs); strings.Count(list, `"firewall"`) != 1 ||
		!strings.Contains(list, `{"protocol":"freedom","settings":{"domainStrategy":"UseIP"},"tag":"~panel-open-direct"}`) ||
		!strings.Contains(string(guarded.RouterConfig), `"ip":["192.168.1.1"],"outboundTag":"~panel-open-direct"`) {
		t.Error(list, string(guarded.RouterConfig))
	}
	open := config(`{"servers":["192.168.1.1"]}`) // nothing blocks it, so nothing is added
	open.RouterConfig = []byte(`{"rules":[]}`)
	allowPrivateDNS(open)
	if string(open.RouterConfig) != `{"rules":[]}` {
		t.Error(string(open.RouterConfig))
	}
	public := config(`{"servers":["1.1.1.1"]}`)
	before := string(public.RouterConfig)
	allowPrivateDNS(public)
	if string(public.RouterConfig) != before || string(public.DNSConfig) != `{"servers":["1.1.1.1"]}` {
		t.Error("a public DNS server changed the config")
	}
}

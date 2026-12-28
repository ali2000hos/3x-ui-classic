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
	public := config(`{"servers":["1.1.1.1"]}`)
	before := string(public.RouterConfig)
	allowPrivateDNS(public)
	if string(public.RouterConfig) != before || string(public.DNSConfig) != `{"servers":["1.1.1.1"]}` {
		t.Error("a public DNS server changed the config")
	}
}

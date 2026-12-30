package service

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestCheckInboundSettings(t *testing.T) {
	short := `{"method":"2022-blake3-aes-256-gcm","password":"c2hvcnQ="}`
	good := `{"method":"2022-blake3-aes-128-gcm","password":"MTIzNDU2Nzg5MDEyMzQ1Ng=="}`
	overlap := `{"peers":[{"allowedIPs":["10.0.0.0/24"]},{"allowedIPs":["10.0.0.2/32"]}]}`
	apart := `{"peers":[{"allowedIPs":["10.0.0.2/32","fd00::2"]},{"allowedIPs":["10.0.0.3/32"]}]}`
	for name, c := range map[string]struct {
		protocol      model.Protocol
		before, after string
		refused       bool
	}{
		"short key":        {model.Shadowsocks, "", short, true},
		"kept short key":   {model.Shadowsocks, short, short, false},
		"good key":         {model.Shadowsocks, "", good, false},
		"overlapping":      {model.WireGuard, "", overlap, true},
		"kept overlapping": {model.WireGuard, overlap, overlap, false},
		"apart":            {model.WireGuard, "", apart, false},
		"old overlap":      {model.WireGuard, overlap, strings.Replace(overlap, "]}]}", "]},{\"allowedIPs\":[\"10.0.0.9/32\"]}]}", 1), false},
	} {
		if err := checkInboundSettings(c.protocol, c.before, c.after); (err != nil) != c.refused {
			t.Error(name, err)
		}
	}
}

func TestShortObfsPasswordIsRefused(t *testing.T) {
	stream := func(password string) string {
		return `{"finalmask":{"udp":[{"type":"salamander","settings":{"password":"` + password + `"}}]}}`
	}
	if checkObfsPassword("", stream("abc")) == nil || checkObfsPassword("", stream("abcd")) != nil ||
		checkObfsPassword(stream(""), stream("")) != nil {
		t.Fatal("salamander password check")
	}
}

func TestOpenProxyIsRefused(t *testing.T) {
	in := func(protocol model.Protocol, listen, settings string) *model.Inbound {
		return &model.Inbound{Protocol: protocol, Listen: listen, Settings: settings}
	}
	open := in(model.HTTP, "", `{"accounts":[]}`)
	for name, c := range map[string]struct {
		in      *model.Inbound
		refused bool
	}{
		"http":            {open, true},
		"http account":    {in(model.HTTP, "", `{"accounts":[{"user":"a","pass":"b"}]}`), false},
		"http local":      {in(model.HTTP, "127.0.0.1", `{}`), false},
		"http lan":        {in(model.HTTP, "192.168.1.1", `{}`), false},
		"http public":     {in(model.HTTP, "8.8.8.8", `{}`), true},
		"http socket":     {in(model.HTTP, "/run/p.sock", `{}`), false},
		"mixed password":  {in(model.Mixed, "0.0.0.0", `{"auth":"password","accounts":[]}`), true},
		"mixed by choice": {in(model.Mixed, "", `{"auth":"noauth"}`), false},
	} {
		if err := checkOpenProxy(&model.Inbound{}, c.in); (err != nil) != c.refused {
			t.Error(name, err)
		}
	}
	if checkOpenProxy(open, open) != nil {
		t.Error("one that is open already must stay editable")
	}
}

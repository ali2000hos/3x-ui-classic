package service

import (
	"context"
	"fmt"
	"net"
	"slices"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/localops"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDomainDNSReplies(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		var packet [1500]byte
		for {
			n, peer, err := conn.ReadFrom(packet[:])
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(packet[:n]) != nil || len(m.Questions) != 1 {
				return
			}
			q := m.Questions[0]
			m.Header.Response = true
			m.Header.RecursionAvailable = true
			m.Additionals = nil
			h := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 120}
			switch q.Type {
			case dnsmessage.TypeAAAA:
				h.TTL = 42
				m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}}}
			case dnsmessage.TypeA:
				m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}}}
			}
			b, err := m.Pack()
			if err != nil {
				return
			}
			if _, err = conn.WriteTo(b, peer); err != nil {
				return
			}
		}
	}()
	obs := lookupDomain(t.Context(), "saved.example.test", func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, conn.LocalAddr().String())
	})
	if !slices.Equal(obs.IPs, []string{"192.0.2.7", "::1"}) || obs.TTL == nil || *obs.TTL != 42 {
		t.Fatalf("DNS result: %+v", obs)
	}
}

func TestDomainDNSHistory(t *testing.T) {
	trustServiceDB(t)
	t.Setenv("XUI_DB_FOLDER", t.TempDir())
	in := model.Inbound{UserId: 2, Tag: "own", Port: 9000, Protocol: model.VLESS, Enable: true, StreamSettings: `{"network":"ws","wsSettings":{"host":"saved.example.test"}}`}
	if err := database.GetDB().Create(&in).Error; err != nil {
		t.Fatal(err)
	}
	cmd := localops.Command{Action: "dns-watch", Domain: "saved.example.test"}
	if _, err := LocalDNSAction(2, cmd); err == nil {
		t.Fatal("unconfirmed watch")
	}
	cmd.Confirm = true
	if _, err := LocalDNSAction(1, cmd); err == nil {
		t.Fatal("other owner")
	}
	if _, err := LocalDNSAction(2, cmd); err != nil {
		t.Fatal(err)
	}
	watch, err := watchedDomains(2)
	if err != nil || len(watch) != 1 || watch[0].Domain != cmd.Domain {
		t.Fatalf("watch: %+v %v", watch, err)
	}
	book, err := loadDomainDNS(2)
	if err != nil {
		t.Fatal(err)
	}
	m := book[cmd.Domain]
	if m == nil || !m.Watch || m.Latest.At != 0 {
		t.Fatal("watch was not saved")
	}
	first := DNSObservation{At: 1, IPs: []string{"192.0.2.1"}}
	second := DNSObservation{At: 2, IPs: []string{"192.0.2.2"}}
	m.record(first, false)
	m.record(first, false)
	m.record(second, true)
	m.record(DNSObservation{At: 3, IPs: []string{}}, true)
	if m.LastValid.At != 2 || !m.Changed || len(m.History) != 3 || !slices.Equal(first.IPs, m.Baseline) {
		t.Fatalf("record: %+v", m)
	}
	if err = book.save(2); err != nil {
		t.Fatal(err)
	}
	if LocalDNSQuality(1) != nil {
		t.Fatal("other owner's DNS summary")
	}
	q := LocalDNSQuality(2)
	for _, k := range []string{"monitored", "failed", "changed", "checked", "certMismatch"} {
		if q[k] != 1 {
			t.Fatal(k, q)
		}
	}
	cmd.Action = "dns-accept"
	if _, err = LocalDNSAction(2, cmd); err == nil {
		t.Fatal("accepted failed answer")
	}
	m.record(second, false)
	if err = book.save(2); err != nil {
		t.Fatal(err)
	}
	cmd.Target = first.IPs[0]
	if _, err = LocalDNSAction(2, cmd); err == nil {
		t.Fatal("accepted stale answer")
	}
	cmd.Target = second.IPs[0]
	if _, err = LocalDNSAction(2, cmd); err != nil {
		t.Fatal(err)
	}
	cmd.Action = "dns-stop"
	if _, err = LocalDNSAction(2, cmd); err != nil {
		t.Fatal(err)
	}
	rows, err := LocalDomains(t.Context(), 2, "")
	if err != nil || len(rows) != 1 || rows[0].Monitor.Watch || rows[0].Monitor.Changed || !slices.Equal(rows[0].Monitor.Baseline, second.IPs) {
		t.Fatalf("rows: %+v %v", rows, err)
	}
	watch, err = watchedDomains(2)
	if err != nil || len(watch) != 0 {
		t.Fatal("watch was not stopped")
	}
	cmd.Action = "dns-watch"
	if _, err = LocalDNSAction(2, cmd); err != nil {
		t.Fatal(err)
	}
	if err = database.GetDB().Delete(&in).Error; err != nil {
		t.Fatal(err)
	}
	watch, err = watchedDomains(2)
	if err != nil || len(watch) != 0 || LocalDNSQuality(2) != nil {
		t.Fatal("deleted binding retained")
	}
	for i := range 20 {
		m.record(DNSObservation{At: int64(i + 4), IPs: []string{fmt.Sprintf("192.0.2.%d", i)}}, false)
	}
	if len(m.History) != 12 {
		t.Fatal("history is unbounded")
	}
}

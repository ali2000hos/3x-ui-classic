package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/localops"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"golang.org/x/net/dns/dnsmessage"
)

type DNSObservation struct {
	At  int64
	IPs []string
	TTL *uint32
}

type DomainDNS struct {
	Watch, Changed, CertMismatch bool
	Latest                       DNSObservation
	LastValid                    *DNSObservation
	Baseline                     []string
	History                      []DNSObservation
}

// Observe UDP replies in the resolver already doing the lookup. Hosts-file
// and TCP-only results have no recorded TTL. Never query a public fallback.
type ttlConn struct {
	*net.UDPConn
	observe func([]byte)
}

func (c ttlConn) Read(p []byte) (int, error) {
	n, err := c.UDPConn.Read(p)
	if err == nil {
		c.observe(p[:n])
	}
	return n, err
}

func lookupDomain(ctx context.Context, domain string, dial func(context.Context, string, string) (net.Conn, error)) DNSObservation {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var mu sync.Mutex
	var ttl *uint32
	observe := func(packet []byte) {
		var m dnsmessage.Message
		if m.Unpack(packet) != nil || !m.Response || m.Truncated || m.RCode != dnsmessage.RCodeSuccess ||
			len(m.Questions) != 1 || !strings.EqualFold(m.Questions[0].Name.String(), domain+".") {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, answer := range m.Answers {
			switch answer.Header.Type {
			case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeCNAME:
				if ttl == nil || answer.Header.TTL < *ttl {
					n := answer.Header.TTL
					ttl = &n
				}
			}
		}
	}
	r := net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if udp, ok := conn.(*net.UDPConn); ok && err == nil {
			return ttlConn{udp, observe}, nil
		}
		return conn, err
	}}
	ips, err := r.LookupHost(ctx, domain+".")
	result := DNSObservation{At: time.Now().Unix(), IPs: []string{}}
	if err == nil && len(ips) > 0 {
		slices.Sort(ips)
		result.IPs = slices.Compact(ips)
		mu.Lock()
		result.TTL = ttl
		mu.Unlock()
	}
	return result
}

func (m *DomainDNS) record(obs DNSObservation, mismatch bool) {
	if m.Latest.At == 0 || !slices.Equal(m.Latest.IPs, obs.IPs) {
		m.History = append(m.History, obs)
		if len(m.History) > 12 {
			m.History = m.History[1:]
		}
	}
	m.Latest = obs
	m.CertMismatch = mismatch
	if len(obs.IPs) > 0 {
		m.LastValid = &obs
		if len(m.Baseline) == 0 {
			m.Baseline = obs.IPs
		}
		m.Changed = !slices.Equal(m.Baseline, obs.IPs)
	}
}

type domainBook map[string]*DomainDNS

var domainDNSMu sync.Mutex

func dnsKey(owner int) string { return fmt.Sprintf("domainDNS/%d", owner) }

func loadDomainDNS(owner int) (domainBook, error) {
	book := domainBook{}
	row, err := (&SettingService{}).getSetting(dnsKey(owner))
	if database.IsNotFound(err) {
		return book, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal([]byte(row.Value), &book) != nil || book == nil {
		return nil, errors.New("invalid domain history")
	}
	return book, nil
}

func (b domainBook) save(owner int) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return (&SettingService{}).saveSetting(dnsKey(owner), string(data))
}

func (b domainBook) entry(name string) (*DomainDNS, error) {
	if m := b[name]; m != nil {
		return m, nil
	}
	if len(b) >= 64 {
		var oldest string
		for k, v := range b {
			if v != nil && !v.Watch && (oldest == "" || v.Latest.At < b[oldest].Latest.At) {
				oldest = k
			}
		}
		if oldest == "" {
			return nil, errors.New("limit of 64 monitored domains reached")
		}
		delete(b, oldest)
	}
	b[name] = &DomainDNS{}
	return b[name], nil
}

func LocalDNSAction(owner int, cmd localops.Command) ([]*DomainStatus, error) {
	if !cmd.Confirm || !localops.ValidHost(cmd.Domain) {
		return nil, errors.New("confirm a configured DNS name")
	}
	list, err := domainInventory(owner, cmd.Domain)
	if err != nil {
		return nil, err
	}
	domainDNSMu.Lock()
	defer domainDNSMu.Unlock()
	book, err := loadDomainDNS(owner)
	if err != nil {
		return nil, err
	}
	m, err := book.entry(cmd.Domain)
	if err != nil {
		return nil, err
	}
	switch cmd.Action {
	case "dns-watch", "dns-stop":
		m.Watch = cmd.Action == "dns-watch"
	case "dns-accept":
		if len(m.Latest.IPs) == 0 || strings.Join(m.Latest.IPs, ",") != cmd.Target {
			return nil, errors.New("check the current DNS answer again")
		}
		m.Baseline, m.Changed = m.Latest.IPs, false
	default:
		return nil, errors.New("unknown DNS operation")
	}
	list[0].Monitor = m
	return list, book.save(owner)
}

func observeDomain(ctx context.Context, owner int, d *DomainStatus, automatic bool) error {
	obs := lookupDomain(ctx, d.Domain, (&net.Dialer{}).DialContext)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	d.DNS = obs.IPs
	mismatch := false
	for _, cert := range d.Certificates {
		if cert.Problem == "SAN mismatch" {
			mismatch = true
		}
	}
	domainDNSMu.Lock()
	defer domainDNSMu.Unlock()
	book, err := loadDomainDNS(owner)
	if err != nil {
		return err
	}
	if automatic && (book[d.Domain] == nil || !book[d.Domain].Watch) {
		return nil
	}
	m, err := book.entry(d.Domain)
	if err != nil {
		return err
	}
	m.record(obs, mismatch)
	d.Monitor = m
	return book.save(owner)
}

// Keep watches scoped to current bindings. A deleted name must not keep
// triggering lookups or count against the limit.
func watchedDomains(owner int) ([]*DomainStatus, error) {
	domainDNSMu.Lock()
	defer domainDNSMu.Unlock()
	book, err := loadDomainDNS(owner)
	if err != nil || len(book) == 0 {
		return nil, err
	}
	list, err := domainInventory(owner, "")
	if err != nil {
		return nil, err
	}
	var watched []*DomainStatus
	current := domainBook{}
	for _, d := range list {
		if m := book[d.Domain]; m != nil && !d.IsIP {
			current[d.Domain] = m
			if m.Watch {
				watched = append(watched, d)
			}
		}
	}
	if len(book) != len(current) {
		err = current.save(owner)
	}
	return watched, err
}

func MonitorLocalDNS(ctx context.Context) {
	u, err := (&UserService{}).GetFirstUser()
	if err != nil {
		return
	}
	list, err := watchedDomains(u.Id)
	if err != nil {
		logger.Warning("could not load monitored domains")
		return
	}
	for _, d := range list {
		if ctx.Err() != nil {
			return
		}
		if err := observeDomain(ctx, u.Id, d, true); err != nil && ctx.Err() == nil {
			logger.Warning("could not save domain DNS observation")
		}
	}
}

func LocalDNSQuality(owner int) map[string]int {
	book, err := loadDomainDNS(owner)
	if err != nil || len(book) == 0 {
		return nil
	}
	out := map[string]int{"monitored": 0, "checked": 0, "changed": 0, "failed": 0, "certMismatch": 0}
	for _, m := range book {
		if m == nil {
			continue
		}
		if m.Watch {
			out["monitored"]++
		}
		if m.Latest.At == 0 {
			continue
		}
		out["checked"]++
		if m.Changed {
			out["changed"]++
		}
		if len(m.Latest.IPs) == 0 {
			out["failed"]++
		}
		if m.CertMismatch {
			out["certMismatch"]++
		}
	}
	return out
}

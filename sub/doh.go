package sub

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/clientip"
	"github.com/mhsanaei/3x-ui/v2/util/ratelimit"
	"github.com/mhsanaei/3x-ui/v2/web/middleware"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"golang.org/x/net/dns/dnsmessage"
)

const dnsMedia = "application/dns-message"

type privateDNS struct {
	seal              cipher.AEAD
	base, proxies     string
	client            http.Client
	ips, subs, health *ratelimit.Limiter
	slots             chan struct{}
	access            sync.Map // dnsAccess by subscription and profile
	check             sync.Mutex
}
type dnsAccess struct {
	ok    bool
	until time.Time
}
type dnsGrant struct {
	Sub, Profile, Device string
	Until                int64
}

func (a *SUBController) initDNS(g *gin.RouterGroup) {
	for _, p := range a.subJsonService.profiles {
		if !p.PrivateDoH {
			continue
		}
		settings := service.SettingService{}
		raw, _, _ := a.subService.BuildURLs("https", "", a.subPath, "", "", "doh")
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return
		}
		secret, err := settings.GetSecret()
		if err != nil || len(secret) < 16 {
			return
		}
		key, err := hkdf.Key(sha256.New, secret, nil, "subscription/private-dns/v1", 32)
		if err != nil {
			return
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return
		}
		seal, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return
		}
		proxies, err := settings.GetTrustedProxies()
		if err != nil {
			return
		}
		a.doh = &privateDNS{seal: seal, base: strings.TrimRight(raw, "/") + "/", proxies: proxies,
			client: http.Client{Transport: externalClient.Transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
			// clients ask through the tunnel, so all of them can share the address of this server
			ips: ratelimit.New(12000, time.Minute), subs: ratelimit.New(1200, time.Minute), health: ratelimit.New(4, time.Minute), slots: make(chan struct{}, 16)}
		group := g.Group(a.subPath)
		group.GET("doh/:ticket", a.resolveDNS)
		group.POST("doh/:ticket", a.resolveDNS)
		return
	}
}

func (d *privateDNS) secure(c *gin.Context) bool {
	if d == nil {
		return false
	}
	peer, ok := clientip.Parse(c.Request.RemoteAddr)
	return c.Request.TLS != nil || ok && clientip.Trusted(peer, d.proxies) && c.GetHeader("X-Forwarded-Proto") == "https"
}

func (a *SUBController) prepareDoH(c *gin.Context, p *subProfile, format string) bool {
	if p == nil || !p.PrivateDoH {
		if format == "doh-health" {
			c.Status(404)
			return false
		}
		return true
	}
	d := a.doh
	if !d.secure(c) {
		c.String(403, "Private DNS requires HTTPS and a configured HTTPS subscription address")
		return false
	}
	id := c.Param("subid")
	if format == "doh-health" {
		if !d.health.Allow(id) {
			c.Status(429)
			return false
		}
		q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		raw, _ := q.Pack()
		start := time.Now()
		var data []byte
		if d.acquire(c.Request.Context()) {
			data = d.exchange(c.Request.Context(), p.RemoteDNS, raw)
			<-d.slots
		}
		var ans dnsmessage.Message
		if ans.Unpack(data) != nil || ans.RCode != dnsmessage.RCodeSuccess {
			c.String(502, "DNS health check failed")
			return false
		}
		for _, r := range ans.Answers {
			if r.Header.Type == dnsmessage.TypeA && strings.EqualFold(r.Header.Name.String(), "example.com.") {
				c.String(200, "DNS OK (%d ms)", time.Since(start).Milliseconds())
				return false
			}
		}
		c.String(502, "DNS health check returned no address")
		return false
	}
	grant := dnsGrant{Sub: id, Profile: p.Name, Until: time.Now().Add(7 * 24 * time.Hour).Unix()}
	if c.Writer.Header().Get("X-Hwid-Allowed") == "true" {
		grant.Device = fmt.Sprintf("%x", sha256.Sum256([]byte(strings.TrimSpace(c.GetHeader("X-HWID")))))
	}
	raw, _ := json.Marshal(grant)
	p.RemoteDNS = d.base + base64.RawURLEncoding.EncodeToString(d.seal.Seal(nil, nil, raw, []byte(d.base)))
	return true
}

func (a *SUBController) resolveDNS(c *gin.Context) {
	d := a.doh
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	ticket := c.Param("ticket")
	if !d.secure(c) || len(ticket) > 2048 {
		c.Status(404)
		return
	}
	if !d.ips.Allow(c.GetString(middleware.ClientIPKey)) {
		c.Status(429)
		return
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(ticket)
	if err != nil {
		c.Status(404)
		return
	}
	body, err := d.seal.Open(nil, nil, raw, []byte(d.base))
	var grant dnsGrant
	if err != nil || json.Unmarshal(body, &grant) != nil || grant.Until <= time.Now().Unix() {
		c.Status(404)
		return
	}
	p := a.selectedProfile(grant.Profile)
	if p == nil || !p.PrivateDoH {
		c.Status(404)
		return
	}
	if !d.subs.Allow(grant.Sub) {
		c.Status(429)
		return
	}
	var query []byte
	if c.Request.Method == "GET" {
		v := c.Query("dns")
		if len(v) > 5462 {
			c.Status(413)
			return
		}
		query, err = base64.RawURLEncoding.Strict().DecodeString(v)
	} else {
		if c.ContentType() != dnsMedia {
			c.Status(415)
			return
		}
		query, err = io.ReadAll(io.LimitReader(c.Request.Body, 4097))
	}
	if err != nil || len(query) < 12 || len(query) > 4096 {
		c.Status(400)
		return
	}
	status, answer := a.answerDNS(c.Request.Context(), grant, p, query)
	if status != 200 {
		c.Status(status)
		return
	}
	c.Data(200, dnsMedia, answer)
}

// answerDNS holds a slot for the database work and the upstream query, never for a slow client.
func (a *SUBController) answerDNS(ctx context.Context, grant dnsGrant, p *subProfile, query []byte) (int, []byte) {
	d := a.doh
	if !d.acquire(ctx) {
		return 502, nil
	}
	defer func() { <-d.slots }()
	if !a.mayResolve(grant.Sub, p) {
		return 404, nil
	}
	limited, err := (&service.ClientExtrasService{}).DevicesRestricted(grant.Sub)
	if err != nil {
		return 403, nil
	}
	if limited {
		var n int64
		if grant.Device == "" || database.GetDB().Model(&model.ClientDevice{}).Where("sub_id = ? AND hwid_hash = ? AND NOT blocked", grant.Sub, grant.Device).Count(&n).Error != nil || n != 1 {
			return 403, nil
		}
	}
	answer := d.exchange(ctx, p.RemoteDNS, query)
	if answer == nil {
		return 502, nil
	}
	return 200, answer
}

// mayResolve reports whether the subscription has an active client in the profile. Reading that
// takes every client of its inbounds, so it is done one at a time and kept for a short while.
func (a *SUBController) mayResolve(sub string, p *subProfile) bool {
	d, key := a.doh, sub+"\n"+p.Name
	cached := func() (dnsAccess, bool) {
		v, _ := d.access.Load(key)
		access, _ := v.(dnsAccess)
		return access, time.Now().Before(access.until)
	}
	if access, fresh := cached(); fresh {
		return access.ok
	}
	d.check.Lock()
	defer d.check.Unlock()
	if access, fresh := cached(); fresh {
		return access.ok
	}
	ins, err := a.subService.exportInbounds(sub, p)
	if err != nil {
		return false
	}
	now := time.Now()
	d.access.Range(func(key, v any) bool {
		if !now.Before(v.(dnsAccess).until) {
			d.access.Delete(key)
		}
		return true
	})
	d.access.Store(key, dnsAccess{len(ins) > 0, now.Add(30 * time.Second)})
	return len(ins) > 0
}

// acquire waits a little for one of the slots, since browsers ask for many names at once.
func (d *privateDNS) acquire(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	select {
	case d.slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// Send a single question. Never forward cookies, client subnet, headers or query ID.
func (d *privateDNS) exchange(ctx context.Context, upstream string, raw []byte) []byte {
	var q dnsmessage.Message
	if q.Unpack(raw) != nil || q.Response || q.OpCode != 0 || len(q.Questions) != 1 || len(q.Answers)+len(q.Authorities) != 0 {
		return nil
	}
	question := q.Questions[0]
	if question.Class != dnsmessage.ClassINET {
		return nil
	}
	switch question.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, 64, 65:
	default:
		return nil
	}
	q.Header = dnsmessage.Header{RecursionDesired: true}
	q.Additionals = nil
	wire, err := q.Pack()
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, "POST", upstream, bytes.NewReader(wire))
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return nil
	}
	req.Header.Set("Accept", dnsMedia)
	req.Header.Set("Content-Type", dnsMedia)
	resp, err := d.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != dnsMedia {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	var answer dnsmessage.Message
	if err != nil || len(data) > 65535 || answer.Unpack(data) != nil || !answer.Response || answer.OpCode != 0 || answer.ID != 0 || len(answer.Questions) != 1 || answer.Questions[0] != question {
		return nil
	}
	binary.BigEndian.PutUint16(data, binary.BigEndian.Uint16(raw))
	return data
}

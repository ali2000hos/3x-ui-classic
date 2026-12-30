package sub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

const (
	externalTTL       = 5 * time.Minute
	externalRetry     = time.Minute // before a failed source is asked again
	externalTimeout   = 6 * time.Second
	externalMaxBody   = 2 << 20
	externalMaxLinks  = 1000
	externalCacheSize = 256
	externalUserAgent = "v2rayNG/1.10.0" // many providers answer only known apps
)

// guardExternalDial runs on the resolved address, so a name that changes between a
// check and the connection gets nowhere. Replaced in tests.
var guardExternalDial = func(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || service.IsInternalIP(ip) {
		return errors.New("internal address refused")
	}
	return nil
}

// No proxy from the environment: the guard would see the proxy, not the source.
var externalClient = &http.Client{
	Timeout: externalTimeout,
	Transport: &http.Transport{
		DialContext: (&net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
			return guardExternalDial(network, address, c)
		}}).DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        90 * time.Second,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.User != nil || len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" || (req.URL.Scheme != "http" && req.URL.Scheme != "https") || len(via) >= 5 {
			return errors.New("redirect refused")
		}
		return nil
	},
}

var errSourceRevoked = errors.New("subscription access withdrawn")

type externalSource struct {
	links   []string
	checked time.Time
	failed  bool
	next    time.Time     // when to ask again
	done    chan struct{} // set while a fetch is running
}

var externalCache = struct {
	sync.Mutex
	m map[string]*externalSource
}{m: map[string]*externalSource{}}

// externalSubscription returns the links of a source. Old links are served at once
// while they are refreshed; only the first fetch is waited for, as long as ctx lasts.
func externalSubscription(ctx context.Context, address, userAgent string) []string {
	if userAgent == "" {
		userAgent = externalUserAgent
	}
	key := address + "\n" + userAgent

	externalCache.Lock()
	source := externalCache.m[key]
	if source == nil {
		for old := range externalCache.m { // any one will do to stay bounded
			if len(externalCache.m) < externalCacheSize {
				break
			}
			delete(externalCache.m, old)
		}
		source = &externalSource{}
		externalCache.m[key] = source
	}
	if source.done == nil && time.Now().After(source.next) {
		source.done = make(chan struct{})
		go source.refresh(address, userAgent)
	}
	links, done := source.links, source.done
	externalCache.Unlock()

	if links != nil || done == nil {
		return links
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
	externalCache.Lock()
	defer externalCache.Unlock()
	return source.links
}

func (s *externalSource) refresh(address, userAgent string) {
	links, err := fetchExternal(address, userAgent)
	externalCache.Lock()
	defer externalCache.Unlock()
	s.checked = time.Now()
	s.failed = err != nil
	if errors.Is(err, errSourceRevoked) {
		s.links = nil
	}
	if err != nil {
		// the URL carries a token and the error repeats it: only the host is logged
		host := ""
		if u, e := url.Parse(address); e == nil {
			host = u.Host
		}
		logger.Warning("sub: unable to fetch an external subscription from", host)
		s.next = time.Now().Add(externalRetry)
	} else {
		s.links, s.next = links, time.Now().Add(externalTTL)
	}
	close(s.done)
	s.done = nil
}

func providerSubscription(address string) (string, error) {
	bad := errors.New("expected a public HTTPS subscription with compatible proxy links")
	u, err := url.Parse(address)
	if err != nil || len(address) > 8192 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", bad
	}
	client := *externalClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	raw, err := fetchExternalWith(&client, address, "3X-UI Classic")
	if err != nil || len(raw) > 192<<10 {
		return "", bad
	}
	text := strings.TrimSpace(string(raw))
	if !strings.Contains(text, "://") {
		decoded, ok := decodeAnyBase64(strings.Join(strings.Fields(text), ""))
		if !ok {
			return "", bad
		}
		text = strings.TrimSpace(string(decoded))
	}
	if text == "" || len(text) > 128<<10 {
		return "", bad
	}
	return text, nil
}

func fetchExternalBody(address, userAgent string) ([]byte, error) {
	return fetchExternalWith(externalClient, address, userAgent)
}

func fetchExternalWith(client *http.Client, address, userAgent string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusGone, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return nil, errSourceRevoked
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, externalMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > externalMaxBody {
		return nil, errors.New("too large")
	}
	return body, nil
}
func fetchExternal(address, userAgent string) ([]string, error) {
	body, err := fetchExternalBody(address, userAgent)
	if err != nil {
		return nil, err
	}
	links := shareLinksIn(body)
	if links == nil {
		return nil, errors.New("no usable links")
	}
	return links, nil
}

// shareLinksIn reads a subscription body, plain or base64, keeping only server links.
func shareLinksIn(body []byte) []string {
	text := strings.TrimSpace(string(body))
	if !strings.Contains(text, "://") {
		if decoded, ok := decodeAnyBase64(strings.Join(strings.Fields(text), "")); ok {
			text = string(decoded)
		}
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return []string{}
	}
	// Accept data-only link lists. Never execute directives from a remote config.
	var list struct {
		Links []string `json:"links"`
	}
	switch {
	case strings.HasPrefix(text, "["):
		if json.Unmarshal([]byte(text), &list.Links) != nil {
			return nil
		}
	case strings.HasPrefix(text, "{"):
		if json.Unmarshal([]byte(text), &list) != nil {
			return nil
		}
	default:
		list.Links = strings.Split(text, "\n")
	}
	// An explicit empty list withdraws cached links. A malformed document does not.
	if list.Links != nil && len(list.Links) == 0 {
		return []string{}
	}
	var links []string
	for _, line := range list.Links {
		if line = strings.TrimSpace(line); service.IsShareLink(line) && len(links) < externalMaxLinks {
			// Apps accept forms url.Parse refuses, so only a link without any address is dropped.
			scheme, rest, _ := strings.Cut(line, "://")
			switch scheme {
			case "vless", "trojan", "hysteria2", "hy2", "tuic", "wireguard":
				if !strings.ContainsAny(rest, "@:?") {
					continue
				}
			}
			links = append(links, line)
		}
	}
	return uniqueLinks(links)
}

func decodeAnyBase64(text string) ([]byte, bool) {
	text = strings.TrimRight(text, "=")
	if data, err := base64.RawStdEncoding.DecodeString(text); err == nil {
		return data, true
	}
	data, err := base64.RawURLEncoding.DecodeString(text)
	return data, err == nil
}

// renameShareLink gives a link the name the admin chose, leaving the rest as it is.
func renameShareLink(link, name string) string {
	if name == "" || strings.HasPrefix(link, "tt://") {
		return link
	}
	if payload, ok := strings.CutPrefix(link, "vmess://"); ok {
		var config map[string]any
		if data, ok := decodeAnyBase64(payload); ok && json.Unmarshal(data, &config) == nil && config != nil {
			config["ps"] = name
			return buildVmessLink(config)
		}
	}
	base, _, _ := strings.Cut(link, "#")
	return base + "#" + url.PathEscape(name)
}

// externalLinks returns what the admin added to these clients' subscription. All
// sources together get one time budget: the client app is waiting.
func (s *SubService) externalLinks(emails []string) []string {
	rows, err := (&service.ClientExtrasService{}).ExternalLinks(emails...)
	if err != nil {
		logger.Warning("sub: unable to read external links:", err)
		return nil
	}
	if len(rows) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), externalTimeout)
	defer cancel()

	found := make([][]string, len(rows))
	var wg sync.WaitGroup
	for i, row := range rows {
		if row.Kind == model.ExternalLinkKindSubscription {
			wg.Go(func() { found[i] = externalSubscription(ctx, row.Value, row.UserAgent) })
		} else if row.Remark != "profile:warp" && row.Remark != "profile:wow" {
			found[i] = []string{renameShareLink(row.Value, row.Remark)}
		}
	}
	wg.Wait()

	var links []string
	for _, group := range found {
		links = append(links, group...)
	}
	return uniqueLinks(links)
}

func uniqueLinks(links []string) []string {
	seen := make(map[string]bool, len(links))
	out := links[:0]
	for _, link := range links {
		if !seen[link] {
			out = append(out, link)
			seen[link] = true
		}
	}
	return out
}

func init() {
	controller.ExternalLinkHealth = func(row model.ClientExternalLink) (string, int64, int) {
		agent := row.UserAgent
		if agent == "" {
			agent = externalUserAgent
		}
		externalCache.Lock()
		defer externalCache.Unlock()
		s := externalCache.m[row.Value+"\n"+agent]
		if s == nil {
			return "pending", 0, 0
		}
		status := "ok"
		if s.done != nil {
			status = "refreshing"
		} else if s.failed {
			status = "error"
			if len(s.links) > 0 {
				status = "stale"
			}
		}
		if s.checked.IsZero() {
			return status, 0, 0
		}
		return status, s.checked.UnixMilli(), len(s.links)
	}
}

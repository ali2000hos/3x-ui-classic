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
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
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
		if (req.URL.Scheme != "http" && req.URL.Scheme != "https") || len(via) >= 5 {
			return errors.New("redirect refused")
		}
		return nil
	},
}

type externalSource struct {
	links []string
	next  time.Time     // when to ask again
	done  chan struct{} // set while a fetch is running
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

func fetchExternal(address, userAgent string) ([]string, error) {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := externalClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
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
	return shareLinksIn(body), nil
}

// shareLinksIn reads a subscription body, plain or base64, keeping only server links.
func shareLinksIn(body []byte) []string {
	text := strings.TrimSpace(string(body))
	if !strings.Contains(text, "://") {
		if decoded, ok := decodeAnyBase64(strings.Join(strings.Fields(text), "")); ok {
			text = string(decoded)
		}
	}
	links := []string{}
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimSpace(line); service.IsShareLink(line) && len(links) < externalMaxLinks {
			links = append(links, line)
		}
	}
	return links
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
	if name == "" {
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
		} else {
			found[i] = []string{renameShareLink(row.Value, row.Remark)}
		}
	}
	wg.Wait()

	var links []string
	for _, group := range found {
		for _, link := range group {
			if !slices.Contains(links, link) {
				links = append(links, link)
			}
		}
	}
	return links
}

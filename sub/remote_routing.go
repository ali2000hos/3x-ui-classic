package sub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// A client routing setting that holds one https URL is read from there, after
// upstream's remote_routing.go. The last good value is kept in memory.

const (
	remoteRoutingTTL      = 10 * time.Minute
	remoteRoutingRetry    = 30 * time.Second
	remoteRoutingMaxBody  = 16 << 10
	remoteRoutingMaxValue = 8 << 10 // the result goes into a response header
)

// remoteRoutingURL reports whether the setting is a URL to read the rules from.
func remoteRoutingURL(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if strings.ContainsAny(value, " \t\r\n") {
		return "", false
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", false
	}
	return value, true
}

type remoteRouting struct {
	jsonRules bool
	source    string
	client    *http.Client

	mu       sync.Mutex
	value    string
	fetched  time.Time
	tried    time.Time
	fetching bool
	wg       sync.WaitGroup
}

func newRemoteRouting(source string) *remoteRouting {
	return &remoteRouting{source: source, client: &http.Client{
		Timeout:   6 * time.Second,
		Transport: service.SSRFSafeTransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// a happ:// Location is the answer itself, not an address to request
			if req.URL.Scheme == "happ" {
				return http.ErrUseLastResponse
			}
			if req.URL.Scheme != "https" || len(via) >= 5 {
				return errors.New("redirect refused")
			}
			return nil
		},
	}}
}

// get returns the last good rules at once ("" if none yet) and refreshes old ones in the
// background: a subscription request never waits for the network.
func (r *remoteRouting) get() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if !r.fetching && now.Sub(r.fetched) >= remoteRoutingTTL && now.Sub(r.tried) >= remoteRoutingRetry {
		r.fetching, r.tried = true, now
		r.wg.Add(1)
		go r.refresh()
	}
	return r.value
}

func (r *remoteRouting) refresh() {
	defer r.wg.Done()
	value, err := r.fetch()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fetching = false
	if err != nil {
		// the URL may carry a token, so only its host is logged
		host := ""
		if u, e := url.Parse(r.source); e == nil {
			host = u.Host
		}
		logger.Warning("sub: unable to read the routing rules from", host)
		return
	}
	r.value, r.fetched = value, time.Now()
}

func (r *remoteRouting) fetch() (string, error) {
	resp, err := r.client.Get(r.source)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body []byte
	switch {
	case resp.StatusCode == http.StatusOK:
		body, err = io.ReadAll(io.LimitReader(resp.Body, remoteRoutingMaxBody+1))
		if err != nil {
			return "", err
		}
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		body = []byte(resp.Header.Get("Location"))
	default:
		return "", errors.New(resp.Status)
	}
	if len(body) > remoteRoutingMaxBody {
		return "", errors.New("too large")
	}
	if r.jsonRules {
		var rules []entity.SubRule
		if err := json.Unmarshal(body, &rules); err != nil {
			return "", err
		}
		if err := entity.ValidateSubRules(rules); err != nil {
			return "", err
		}
		if rules == nil {
			return "", errors.New("expected an array of routing rules")
		}
		// Remote data cannot supply client-side file references.
		if err := validateRemoteRules(rules); err != nil {
			return "", err
		}
		return string(body), nil
	}
	return normalizeHappRouting(string(body))
}

// normalizeHappRouting accepts a routing deeplink or a routing profile in JSON.
func normalizeHappRouting(text string) (string, error) {
	text = strings.TrimSpace(text)
	invalid := errors.New("not Happ routing rules")
	isObject := func(raw []byte) (map[string]any, bool) {
		var object map[string]any
		return object, json.Unmarshal(raw, &object) == nil && object != nil
	}
	switch {
	case text == "happ://routing/off":
	case strings.HasPrefix(text, "{"):
		object, ok := isObject([]byte(text))
		if !ok {
			return "", invalid
		}
		compact, err := json.Marshal(object)
		if err != nil {
			return "", err
		}
		text = "happ://routing/onadd/" + base64.StdEncoding.EncodeToString(compact)
	default:
		payload, ok := strings.CutPrefix(text, "happ://routing/onadd/")
		if !ok {
			payload, ok = strings.CutPrefix(text, "happ://routing/add/")
		}
		if !ok || strings.ContainsAny(text, " \r\n") {
			return "", invalid
		}
		decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(payload, "="))
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(payload, "="))
		}
		if _, ok := isObject(decoded); err != nil || !ok {
			return "", invalid
		}
	}
	if len(text) > remoteRoutingMaxValue {
		return "", errors.New("too large for a header")
	}
	return text, nil
}

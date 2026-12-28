package job

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/valyala/fasthttp"
)

type informKey struct {
	inbound, outbound bool
	tag               string
}

// trafficInform sums traffic between webhook posts and posts from its own goroutine, one
// at a time, so a slow receiver does not hold up traffic accounting.
type trafficInform struct {
	mu      sync.Mutex
	clients map[string]*xray.ClientTraffic
	traffic map[informKey]*xray.Traffic
	next    time.Time
	sending bool
}

// collect adds one tick's deltas and returns the request body once a post is due.
// The caller must call done after posting it.
func (i *trafficInform) collect(now time.Time, interval time.Duration, traffics []*xray.Traffic, clients []*xray.ClientTraffic) ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.clients == nil {
		i.clients, i.traffic = map[string]*xray.ClientTraffic{}, map[informKey]*xray.Traffic{}
	}
	for _, c := range clients {
		row := *c
		if old := i.clients[c.Email]; old != nil {
			row.Up += old.Up
			row.Down += old.Down
		}
		i.clients[c.Email] = &row
	}
	for _, t := range traffics {
		row := *t
		key := informKey{t.IsInbound, t.IsOutbound, t.Tag}
		if old := i.traffic[key]; old != nil {
			row.Up += old.Up
			row.Down += old.Down
		}
		i.traffic[key] = &row
	}
	if i.sending || now.Before(i.next) {
		return nil, nil
	}
	sendClients := make([]*xray.ClientTraffic, 0, len(i.clients))
	for _, c := range i.clients {
		sendClients = append(sendClients, c)
	}
	sendTraffic := make([]*xray.Traffic, 0, len(i.traffic))
	for _, t := range i.traffic {
		sendTraffic = append(sendTraffic, t)
	}
	body, err := json.Marshal(map[string]any{"clientTraffics": sendClients, "inboundTraffics": sendTraffic})
	i.clients, i.traffic = nil, nil
	if err != nil {
		return nil, err
	}
	// ticks arrive a few milliseconds off the second; without truncating, one is skipped
	i.next = now.Truncate(time.Second).Add(interval)
	i.sending = true
	return body, nil
}

func (i *trafficInform) done() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.sending = false
}

// drop forgets what was collected, for when the webhook is switched off.
func (i *trafficInform) drop() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.clients, i.traffic, i.next = nil, nil, time.Time{}
}

func (j *XrayTrafficJob) informTrafficToExternalAPI(inboundTraffics []*xray.Traffic, clientTraffics []*xray.ClientTraffic) {
	informURL, err := j.settingService.GetExternalTrafficInformURI()
	if err != nil {
		logger.Warning("get ExternalTrafficInformURI failed:", err)
		return
	}
	seconds, err := j.settingService.GetExternalTrafficInformEvery()
	if err != nil {
		logger.Warning("get ExternalTrafficInformEvery failed:", err)
	}
	body, err := j.inform.collect(time.Now(), time.Duration(seconds)*time.Second, inboundTraffics, clientTraffics)
	if err != nil {
		logger.Warning("parse client/inbound traffic failed:", err)
		return
	}
	if body == nil {
		return
	}
	go func() {
		defer j.inform.done()
		postTraffic(informURL, body)
	}()
}

func postTraffic(url string, body []byte) {
	request := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(request)
	request.Header.SetMethod("POST")
	request.Header.SetContentType("application/json; charset=UTF-8")
	request.SetBody(body)
	request.SetRequestURI(url)
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(response)
	if err := fasthttp.DoTimeout(request, response, 10*time.Second); err != nil {
		logger.Warning("POST ExternalTrafficInformURI failed:", err)
	}
}

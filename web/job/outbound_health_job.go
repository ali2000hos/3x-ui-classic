package job

import (
	"encoding/json"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// outboundStatus is one entry of the observatory in the core's metrics.
type outboundStatus struct {
	Alive       bool   `json:"alive"`
	LastTryTime int64  `json:"last_try_time"`
	OutboundTag string `json:"outbound_tag"`
	HealthPing  *struct {
		All int `json:"all"`
	} `json:"health_ping"`
}

type outboundHealth struct {
	lastTry  int64
	failed   int
	reported bool
}

// outboundTracker turns observatory snapshots into "went down" and "came back"
// events, so that one failed probe on a flaky link stays silent.
type outboundTracker map[string]*outboundHealth

func (t outboundTracker) observe(statuses map[string]outboundStatus, threshold int) (down, up []string) {
	seen := map[string]bool{}
	for key, status := range statuses {
		tag := status.OutboundTag
		if tag == "" {
			tag = key
		}
		seen[tag] = true
		health := t[tag]
		if health == nil {
			health = &outboundHealth{}
			t[tag] = health
		}
		switch {
		case status.LastTryTime != 0: // observatory: count each new probe once
			if status.LastTryTime == health.lastTry {
				continue
			}
			health.lastTry = status.LastTryTime
			health.failed++
		case status.HealthPing != nil && status.HealthPing.All > 0:
			// burstObservatory: not alive means all samples of its window failed
			health.failed = status.HealthPing.All
		default: // nothing probed yet
			continue
		}
		if status.Alive {
			health.failed = 0
			if health.reported {
				health.reported = false
				up = append(up, tag)
			}
		} else if health.failed >= threshold && !health.reported {
			health.reported = true
			down = append(down, tag)
		}
	}
	for tag := range t {
		if !seen[tag] {
			delete(t, tag)
		}
	}
	sort.Strings(down)
	sort.Strings(up)
	return down, up
}

// OutboundHealthJob alerts on outbounds the observatory reports as failing.
// Without an observatory in the Xray config it has nothing to watch.
type OutboundHealthJob struct {
	tgbotService   service.Tgbot
	settingService service.SettingService
	tracker        outboundTracker
}

// NewOutboundHealthJob creates the job with no history.
func NewOutboundHealthJob() *OutboundHealthJob {
	return &OutboundHealthJob{tracker: outboundTracker{}}
}

func (j *OutboundHealthJob) fetch() (map[string]outboundStatus, error) {
	template, err := j.settingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}
	var config struct {
		Metrics struct {
			Listen string `json:"listen"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal([]byte(template), &config); err != nil {
		return nil, err
	}
	listen := strings.TrimSpace(config.Metrics.Listen)
	if listen == "" {
		return nil, nil
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + listen + "/debug/vars")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var vars struct {
		Observatory map[string]outboundStatus `json:"observatory"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&vars); err != nil {
		return nil, err
	}
	return vars.Observatory, nil
}

// Run reads the observatory and reports changes.
func (j *OutboundHealthJob) Run() {
	threshold, err := j.settingService.GetOutboundDownThreshold()
	if err != nil || threshold <= 0 {
		return
	}
	statuses, err := j.fetch()
	if err != nil {
		logger.Debug("outbound health: read metrics:", err)
		return
	}
	down, up := j.tracker.observe(statuses, threshold)
	for _, event := range []struct {
		key  string
		tags []string
	}{{"tgbot.messages.eventOutboundDown", down}, {"tgbot.messages.eventOutboundUp", up}} {
		// one message per state, however many outbounds changed at once
		var lines []string
		for _, tag := range event.tags {
			lines = append(lines, j.tgbotService.I18nBot(event.key, "Tag=="+html.EscapeString(tag)))
		}
		if len(lines) > 0 {
			service.Notify(service.EventOutbound, strings.Join(lines, "\r\n"))
		}
	}
}

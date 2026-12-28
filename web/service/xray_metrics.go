package service

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

// xrayMetricsEvery spaces the reads: the answer also carries every user's traffic counters.
const xrayMetricsEvery = 10 * time.Second

// ObservatoryStatus is what the core last measured for one outbound.
type ObservatoryStatus struct {
	Tag   string `json:"tag"`
	Alive bool   `json:"alive"`
	Delay int64  `json:"delay"` // milliseconds
}

// ReadXrayMetrics decodes /debug/vars of the core's metrics listener into v.
// It reports false when the template has no listener.
func ReadXrayMetrics(template string, v any) (bool, error) {
	var config struct {
		Metrics struct {
			Listen string `json:"listen"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal([]byte(template), &config); err != nil {
		return false, err
	}
	listen := strings.TrimSpace(config.Metrics.Listen)
	if listen == "" {
		return false, nil
	}
	// shorter than the status tick that calls it
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get("http://" + listen + "/debug/vars")
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return true, fmt.Errorf("metrics: HTTP %d", resp.StatusCode)
	}
	return true, json.NewDecoder(resp.Body).Decode(v)
}

// SampleXrayMetrics records the core's memory statistics and observatory delays,
// when the Xray config has a metrics listener.
func (s *ServerService) SampleXrayMetrics(t time.Time) {
	if !s.xraySampling.TryLock() {
		return
	}
	defer s.xraySampling.Unlock()
	if t.Sub(s.xraySampledAt) < xrayMetricsEvery {
		return
	}
	s.xraySampledAt = t
	template, err := s.settingService.GetXrayConfigTemplate()
	if err != nil {
		logger.Debug("xray metrics:", err)
		return
	}
	s.recordXrayMetrics(t, template)
}

func (s *ServerService) recordXrayMetrics(t time.Time, template string) {
	var vars struct {
		MemStats struct {
			HeapAlloc   uint64
			Sys         uint64
			HeapObjects uint64
			NumGC       uint32
			PauseNs     [256]uint64
		} `json:"memstats"`
		Observatory map[string]struct {
			Alive       bool   `json:"alive"`
			Delay       int64  `json:"delay"`
			OutboundTag string `json:"outbound_tag"`
		} `json:"observatory"`
	}
	ok, err := ReadXrayMetrics(template, &vars)
	if err != nil {
		logger.Debug("xray metrics:", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok || err != nil {
		s.observatory = nil // the history stays for when the core is back
		return
	}
	mem := vars.MemStats
	s.addSample("xrHeap", t, float64(mem.HeapAlloc))
	s.addSample("xrSys", t, float64(mem.Sys))
	s.addSample("xrObjects", t, float64(mem.HeapObjects))
	s.addSample("xrGC", t, float64(mem.NumGC))
	if mem.NumGC > 0 {
		s.addSample("xrPause", t, float64(mem.PauseNs[(mem.NumGC+255)%256]))
	}
	s.observatory = map[string]ObservatoryStatus{}
	for key, entry := range vars.Observatory {
		tag := entry.OutboundTag
		if tag == "" {
			tag = key
		}
		s.observatory[tag] = ObservatoryStatus{Tag: tag, Alive: entry.Alive, Delay: entry.Delay}
		// a dead outbound reports a placeholder delay, which would flatten the chart
		if entry.Alive {
			s.addSample(obsPrefix+tag, t, float64(entry.Delay))
		}
	}
	s.dropObservatorySeries(s.observatory)
}

// Observatory returns the last observatory reading, sorted by tag.
func (s *ServerService) Observatory() []ObservatoryStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Collect(maps.Values(s.observatory))
	slices.SortFunc(out, func(a, b ObservatoryStatus) int { return strings.Compare(a.Tag, b.Tag) })
	return out
}

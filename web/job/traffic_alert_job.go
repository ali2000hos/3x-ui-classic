package job

import (
	"html"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/trafficalert"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

const (
	// TrafficAlertPeriod is how often the job must run: the detector reads a
	// longer pause between two checks as a missed one.
	TrafficAlertPeriod = time.Minute
	// one short message even when the limit is set far too low
	trafficAlertListed = 10
)

// TrafficAlertJob reports clients that used more than the limit within the window.
type TrafficAlertJob struct {
	tgbotService service.Tgbot
	detector     *trafficalert.Detector
}

// NewTrafficAlertJob creates the job with an empty window of the given length.
func NewTrafficAlertJob(window time.Duration) *TrafficAlertJob {
	return &TrafficAlertJob{detector: trafficalert.New(window, TrafficAlertPeriod)}
}

// check returns the alert text, empty when no client newly passed the limit.
func (j *TrafficAlertJob) check(at time.Time, limitMB, minutes int) (string, error) {
	var rows []xray.ClientTraffic
	if err := database.GetDB().Model(&xray.ClientTraffic{}).Select("id", "email", "up", "down").Find(&rows).Error; err != nil {
		return "", err
	}
	counters := make([]trafficalert.Counter, len(rows))
	emails := make(map[int]string, len(rows))
	for i, row := range rows {
		counters[i] = trafficalert.Counter{ID: row.Id, Used: row.Up + row.Down}
		emails[row.Id] = row.Email
	}
	over := j.detector.Observe(at, int64(limitMB)<<20, counters)
	if len(over) == 0 {
		return "", nil
	}
	var msg strings.Builder
	msg.WriteString("🚦 " + j.tgbotService.I18nBot("tgbot.messages.clientTrafficHigh",
		"Limit=="+strconv.Itoa(limitMB), "Minutes=="+strconv.Itoa(minutes)))
	for _, offender := range over[:min(len(over), trafficAlertListed)] {
		msg.WriteString("\r\n" + html.EscapeString(emails[offender.ID]) + " — " + common.FormatTraffic(offender.Bytes))
	}
	if more := len(over) - trafficAlertListed; more > 0 {
		msg.WriteString("\r\n" + j.tgbotService.I18nBot("tgbot.messages.clientTrafficMore", "Count=="+strconv.Itoa(more)))
	}
	return msg.String(), nil
}

// Run takes one snapshot of the usage counters.
func (j *TrafficAlertJob) Run() {
	var settingService service.SettingService
	limitMB, minutes, err := settingService.GetTrafficAlertRule()
	if err != nil || limitMB <= 0 {
		return
	}
	msg, err := j.check(time.Now(), limitMB, minutes)
	if err != nil {
		logger.Warning("traffic alert: read usage counters:", err)
		return
	}
	if msg != "" {
		service.Notify(service.EventTraffic, msg)
	}
}

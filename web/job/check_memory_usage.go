package job

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/shirou/gopsutil/v4/mem"
)

// CheckMemoryJob alerts the Telegram admins when memory use passes the configured threshold.
type CheckMemoryJob struct {
	tgbotService   service.Tgbot
	settingService service.SettingService
	alerted        bool
}

// NewCheckMemoryJob creates a new memory monitoring job instance.
func NewCheckMemoryJob() *CheckMemoryJob {
	return new(CheckMemoryJob)
}

// Run sends one alert per excursion above the threshold.
func (j *CheckMemoryJob) Run() {
	threshold, err := j.settingService.GetTgMemory()
	if err != nil || threshold <= 0 || !j.tgbotService.IsRunning() && !service.ChannelsListen(service.EventMemory) {
		return
	}
	info, err := mem.VirtualMemory()
	if err != nil {
		logger.Warning("read memory usage:", err)
		return
	}
	var send bool
	send, j.alerted = memoryAlert(info.UsedPercent, threshold, j.alerted)
	if send {
		service.Notify(service.EventMemory, j.tgbotService.I18nBot("tgbot.messages.memoryThreshold",
			"Percent=="+strconv.FormatFloat(info.UsedPercent, 'f', 2, 64),
			"Threshold=="+strconv.Itoa(threshold)))
	}
}

// memoryAlert reports whether to send now and whether the alarm stays raised.
// Memory stays high for hours, unlike CPU, so it re-arms only after use has
// fallen 5 points below the threshold.
func memoryAlert(used float64, threshold int, alerted bool) (send, stillAlerted bool) {
	if used > float64(threshold) {
		return !alerted, true
	}
	return false, alerted && used > float64(threshold-5)
}

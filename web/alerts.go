package web

import (
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/job"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// startAlertJobs schedules the checks behind alerts, for whichever of the
// Telegram bot and the other channels wants them.
func (s *Server) startAlertJobs() {
	tgOn, err := s.settingService.GetTgbotEnabled()
	tgOn = err == nil && tgOn
	wanted := func(event string) bool { return tgOn || service.ChannelsListen(event) }

	if threshold, err := s.settingService.GetTgCpu(); err == nil && threshold > 0 && wanted(service.EventCPU) {
		s.cron.AddJob("@every 10s", job.NewCheckCpuJob())
	}
	if threshold, err := s.settingService.GetTgMemory(); err == nil && threshold > 0 && wanted(service.EventMemory) {
		s.cron.AddJob("@every 1m", job.NewCheckMemoryJob())
	}
	if limitMB, minutes, err := s.settingService.GetTrafficAlertRule(); err == nil && limitMB > 0 && wanted(service.EventTraffic) {
		s.cron.AddJob("@every "+job.TrafficAlertPeriod.String(), job.NewTrafficAlertJob(time.Duration(minutes)*time.Minute))
	}
	if threshold, err := s.settingService.GetOutboundDownThreshold(); err == nil && threshold > 0 && wanted(service.EventOutbound) {
		s.cron.AddJob("@every 10s", job.NewOutboundHealthJob())
	}
	// with the bot on, its own report job also serves the channels
	if !tgOn && service.ChannelsListen(service.EventReport) {
		runtime, err := s.settingService.GetTgbotRuntime()
		if err != nil || strings.TrimSpace(runtime) == "" {
			runtime = "@daily"
		}
		if _, err := s.cron.AddJob(runtime, job.NewStatsNotifyJob()); err != nil {
			logger.Warningf("failed to schedule the report %q: %v", runtime, err)
		}
	}
}

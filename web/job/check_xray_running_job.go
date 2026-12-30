// Package job provides background job implementations for the 3x-ui web panel,
// including traffic monitoring, system checks, and periodic maintenance tasks.
package job

import (
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// CheckXrayRunningJob monitors Xray process health and restarts it if it crashes.
type CheckXrayRunningJob struct {
	xrayService service.XrayService
	down, up    int // checks in a row
	wait        int // failed checks to let pass before the next restart
}

// NewCheckXrayRunningJob creates a new Xray health check job instance.
func NewCheckXrayRunningJob() *CheckXrayRunningJob {
	return &CheckXrayRunningJob{wait: 1}
}

// Run restarts a crashed Xray once it is down for 2 consecutive checks.
func (j *CheckXrayRunningJob) Run() {
	if !j.due(j.xrayService.DidXrayCrash()) {
		return
	}
	if err := j.xrayService.ApplyPendingRestart(false); err != nil {
		logger.Error("Restart xray failed:", err)
	}
}

// due doubles the wait after every restart, up to a minute: building the config and starting
// a core that exits at once would otherwise keep a small server busy. A minute of health resets it.
func (j *CheckXrayRunningJob) due(crashed bool) bool {
	if !crashed {
		j.down = 0
		if j.up++; j.up >= 60 {
			j.wait = 1
		}
		return false
	}
	j.up = 0
	if j.down++; j.down <= j.wait {
		return false
	}
	j.down, j.wait = 0, min(j.wait*2, 60)
	return true
}

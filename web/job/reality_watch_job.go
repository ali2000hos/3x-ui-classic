package job

import "github.com/mhsanaei/3x-ui/v2/web/service"

// RealityWatchJob replaces a dead REALITY target with one of the inbound's spares.
type RealityWatchJob struct {
	watch       service.RealityWatchService
	xrayService service.XrayService
}

// NewRealityWatchJob creates the job; it does nothing for inbounds without spares.
func NewRealityWatchJob() *RealityWatchJob {
	return new(RealityWatchJob)
}

// Run checks the watched targets once.
func (j *RealityWatchJob) Run() {
	if j.watch.Check() {
		j.xrayService.SetToNeedRestart()
	}
}

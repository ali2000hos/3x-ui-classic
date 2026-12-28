package job

import (
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// WarpRotateJob replaces the WARP account when its schedule says so. Off by default.
type WarpRotateJob struct {
	warpService service.WarpService
	xrayService service.XrayService
}

// NewWarpRotateJob creates a new WARP rotation job.
func NewWarpRotateJob() *WarpRotateJob {
	return new(WarpRotateJob)
}

// Run rotates the account if it is due.
func (j *WarpRotateJob) Run() {
	changed, err := j.warpService.RotateIfDue()
	if err != nil {
		logger.Warning("scheduled WARP IP change failed:", err)
	}
	if changed {
		j.xrayService.SetToNeedRestart()
	}
}

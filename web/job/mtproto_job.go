package job

import (
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// MTProtoJob runs the MTProto inbounds, which live outside Xray. Their traffic is
// collected by the Xray traffic job.
type MTProtoJob struct{}

// NewMTProtoJob creates the job.
func NewMTProtoJob() *MTProtoJob {
	return new(MTProtoJob)
}

// Run reads the traffic, then starts, updates and stops processes to match the database.
func (j *MTProtoJob) Run() {
	mtproto.Default.Sample()
	service.ReconcileMTProto()
}

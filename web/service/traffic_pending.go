package service

import (
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// trafficSample is traffic read from the core and not yet in the database.
type trafficSample struct {
	inbounds []*xray.Traffic
	clients  []*xray.ClientTraffic
}

// pendingTraffic is guarded by inboundWrites.
var pendingTraffic trafficSample

// merge adds what is pending to a new sample, one entry per tag and e-mail.
func (p trafficSample) merge(inbounds []*xray.Traffic, clients []*xray.ClientTraffic) ([]*xray.Traffic, []*xray.ClientTraffic) {
	type tag struct {
		inbound bool
		name    string
	}
	byTag := map[tag]*xray.Traffic{}
	var mergedInbounds []*xray.Traffic
	for _, t := range append(append([]*xray.Traffic{}, p.inbounds...), inbounds...) {
		key := tag{t.IsInbound, t.Tag}
		if sum := byTag[key]; sum != nil {
			sum.Up += t.Up
			sum.Down += t.Down
			continue
		}
		copied := *t
		byTag[key] = &copied
		mergedInbounds = append(mergedInbounds, &copied)
	}
	byEmail := map[string]*xray.ClientTraffic{}
	var mergedClients []*xray.ClientTraffic
	for _, t := range append(append([]*xray.ClientTraffic{}, p.clients...), clients...) {
		if sum := byEmail[t.Email]; sum != nil {
			sum.Up += t.Up
			sum.Down += t.Down
			continue
		}
		copied := *t
		byEmail[t.Email] = &copied
		mergedClients = append(mergedClients, &copied)
	}
	return mergedInbounds, mergedClients
}

// CollectSidecars takes what the cores beside Xray counted since the last call.
func CollectSidecars() ([]*xray.Traffic, []*xray.ClientTraffic) {
	clients, inbounds := CollectSing()
	for _, collect := range []func() ([]*xray.ClientTraffic, []*xray.Traffic){CollectTrust, mtproto.Default.Collect} {
		c, i := collect()
		clients, inbounds = append(clients, c...), append(inbounds, i...)
	}
	return inbounds, clients
}

// SaveSidecarTraffic stores the last sample before the panel stops.
func SaveSidecarTraffic() {
	ReconcileTrust() // both read the counters of the running cores first
	ReconcileSing()
	mtproto.Default.Sample()
	inbounds, clients := CollectSidecars()
	// even with nothing new: a sample kept after a failed write dies with the process
	var err error
	for range 3 {
		if _, _, err = (&InboundService{}).AddTraffic(inbounds, clients); err == nil {
			return
		}
		inbounds, clients = nil, nil // now in pendingTraffic
		time.Sleep(200 * time.Millisecond)
	}
	logger.Warning("could not save traffic before the stop:", err)
}

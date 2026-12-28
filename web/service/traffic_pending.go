package service

import "github.com/mhsanaei/3x-ui/v2/xray"

// trafficSample is traffic read from the core and not yet in the database.
type trafficSample struct {
	inbounds []*xray.Traffic
	clients  []*xray.ClientTraffic
}

// pendingTraffic is guarded by inboundWrites.
var pendingTraffic trafficSample

// merge adds what is pending to a new sample, one entry per tag and e-mail.
func (p trafficSample) merge(inbounds []*xray.Traffic, clients []*xray.ClientTraffic) ([]*xray.Traffic, []*xray.ClientTraffic) {
	if len(p.inbounds) == 0 && len(p.clients) == 0 {
		return inbounds, clients
	}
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

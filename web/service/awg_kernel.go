package service

import (
	"fmt"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgkern"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Serialize interface changes and counter sampling so an old peer's traffic
// cannot be attributed to an identity reused after reconfiguration.
var kernelAWG struct {
	sync.Mutex
	active []amneziawgkern.Desired
}

func setKernelAWG(desired []amneziawgkern.Desired) error {
	kernelAWG.Lock()
	defer kernelAWG.Unlock()
	manager := amneziawgkern.GetManager()
	if err := manager.Reconcile(desired); err != nil {
		// Fail closed on a rejected peer update or removed credential.
		manager.StopAll()
		kernelAWG.active = nil
		return err
	}
	kernelAWG.active = desired
	return nil
}

func stopKernelAWG() {
	kernelAWG.Lock()
	defer kernelAWG.Unlock()
	amneziawgkern.GetManager().StopAll()
	kernelAWG.active = nil
}

func kernelTraffic(inst amneziawg.Instance, deltas []amneziawgkern.Delta) (*xray.Traffic, []*xray.ClientTraffic) {
	t := &xray.Traffic{Tag: inst.Tag, IsInbound: true}
	var clients []*xray.ClientTraffic
	names := make(map[string]string, len(inst.Peers))
	for _, peer := range inst.Peers {
		names[peer.PublicKey] = peer.Email
	}
	for _, d := range deltas {
		email := names[d.PublicKey]
		if email == "" {
			continue
		}
		t.Up += d.Up
		t.Down += d.Down
		clients = append(clients, &xray.ClientTraffic{InboundId: inst.Id, Email: email, Up: d.Up, Down: d.Down})
	}
	return t, clients
}

func collectKernelAWG() (ts []*xray.Traffic, cs []*xray.ClientTraffic) {
	kernelAWG.Lock()
	defer kernelAWG.Unlock()
	m, c := amneziawgkern.GetManager(), amneziawgkern.GetCollector()
	for _, d := range kernelAWG.active {
		inst := d.Instance
		state, ok := m.TrafficStateFor(inst.Id)
		if !ok {
			continue
		}
		stats, err := amneziawgkern.Dump(state.Name)
		if err != nil {
			logger.Warning("AWG peer stats: ", err)
			continue
		}
		if state.Adopted {
			m.PrimeAdoptedTrafficBaseline(inst.Id, state.Generation, stats, c)
		}
		names := make(map[string]string, len(inst.Peers))
		for _, peer := range inst.Peers {
			names[peer.PublicKey] = peer.Email
		}
		c.SetEmails(state.Name, names)
		c.ObserveHandshakes(state.Name, stats)
		c.ObserveEndpoints(state.Name, stats, time.Now(), 3*time.Minute)
		if state.Adopted {
			continue
		}
		t, clients := kernelTraffic(inst, c.Delta(state.Name, stats))
		if len(clients) > 0 {
			ts = append(ts, t)
			cs = append(cs, clients...)
		}
	}
	return
}

func kernelDesired(inst amneziawg.Instance) (amneziawgkern.Desired, error) {
	if !inst.KernelMode {
		return amneziawgkern.Desired{}, fmt.Errorf("kernel mode not selected")
	}
	if err := amneziawgkern.Preflight(inst, inst.RouteThroughXray); err != nil {
		return amneziawgkern.Desired{}, err
	}
	return amneziawgkern.Desired{Instance: inst, EgressInterface: inst.ExternalInterface, RouteThroughXray: inst.RouteThroughXray}, nil
}

package coremgr

import (
	"context"
	"errors"
	"maps"
	"strconv"
	"time"
)

var errSessionExpired = errors.New("VPN session expired. Sign out and authorize again")
var errPlanBusy = errors.New("wait for server sync to finish and sign out before deleting a retained account")
var errPlanSync = errors.New("server sync unavailable. Last verified list preserved")
var errSessionKept = errors.New("session kept, Windscribe was not contacted. Finish the current sign-in or repair WSNet " + windSessionVersion + " on the Windscribe card, then sign out again")
var errRemoteLogout = errors.New("local session removed. Remote sign-out not confirmed, review active sessions with the provider")

func ValidSyncHours(h int) bool { return h == 0 || h == 1 || h == 6 || h == 12 || h == 24 }

func (m *Manager) saveSessionPlan(action string, i Instance, f *providerFlow, count int) (string, error) {
	if f.keepSession {
		if f.session == "" || len(f.session) > 65536 || !ValidSyncHours(f.syncHours) {
			return "", errPlan
		}
		i.Options = maps.Clone(i.Options)
		i.Options["planSession"] = f.session
		i.Options["planHours"] = strconv.Itoa(f.syncHours)
		i.Options["planStatus"] = "ok"
		i.Options["planUsed"], i.Options["planLimit"] = f.sessionUsed, f.sessionLimit
	}
	result, e := m.savePlan(action, i, f.planOwner, count)
	if e == nil && f.keepSession {
		f.stop = nil
		f.session = ""
	}
	return result, e
}

func (m *Manager) syncState(i Instance, s *State) {
	if i.Kind != VPN {
		return
	}
	o := i.Options
	s.PlanSession = o["planSession"] != ""
	s.PlanPublic = publicSync(i)
	s.PlanSyncHours, _ = strconv.Atoi(o["planHours"])
	s.PlanSyncStatus = o["planStatus"]
	if m.syncing[i.Name] != nil {
		s.PlanSyncStatus = "busy"
	}
	if s.PlanSession {
		s.PlanUsed, _ = strconv.ParseInt(o["planUsed"], 10, 64)
		s.PlanLimit, _ = strconv.ParseInt(o["planLimit"], 10, 64)
	}
}

func useSyncedCatalog(i Instance) bool {
	_, last := planMetadata(i)
	return last > 0 && (i.Options["planHours"] != "" && i.Options["planHours"] != "0" || time.Since(time.Unix(last, 0)) < 10*time.Minute)
}
func syncDue(i Instance, now int64) bool {
	o := i.Options
	hours, _ := strconv.Atoi(o["planHours"])
	if hours == 0 || !ValidSyncHours(hours) || o["planStatus"] == "expired" || o["revoked"] != "" {
		return false
	}
	last, _ := strconv.ParseInt(o["planUpdated"], 10, 64)
	tried, _ := strconv.ParseInt(o["planAttempt"], 10, 64)
	return now-last >= int64(hours)*3600 && now-tried >= 900
}

// The existing five-second watchdog schedules at most one background request.
func (m *Manager) SyncDuePlans(notify func(string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.paused(VPN) || len(m.syncing) > 0 {
		return
	}
	for _, i := range m.instances {
		if i.Kind == VPN && syncDue(i, time.Now().Unix()) {
			go m.PlanAction(context.Background(), "planAuto", i, 0, notify)
			return
		}
	}
}

func (m *Manager) PlanAction(ctx context.Context, action string, ref Instance, hours int, notify func(string)) error {
	m.mu.Lock()
	i, ok := m.instances[ref.Name]
	o := i.Options
	retained := o["planSession"] != ""
	if m.closed || !ok || ref.Kind != VPN || i.Kind != VPN || o["accountID"] != ref.Options["accountID"] || !ValidSyncHours(hours) || (!retained && !publicSync(i)) || action == "planLogout" && !retained {
		m.mu.Unlock()
		return errPlan
	}
	if m.syncing[i.Name] != nil {
		m.mu.Unlock()
		return errPlanBusy
	}
	i.Options = maps.Clone(o)
	switch action {
	case "planSchedule":
		defer m.mu.Unlock()
		i.Options["planHours"] = strconv.Itoa(hours)
		return m.storeSync(i)
	case "planAuto":
		if len(m.syncing) > 0 || m.paused(VPN) || !syncDue(i, time.Now().Unix()) {
			m.mu.Unlock()
			return nil
		}
	case "planSync", "planLogout":
	default:
		m.mu.Unlock()
		return errPlan
	}
	logout := action == "planLogout"
	if !logout && o["planStatus"] == "expired" {
		m.mu.Unlock()
		return errSessionExpired
	}
	if m.syncing == nil {
		m.syncing = make(map[string]context.CancelFunc)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	m.syncing[i.Name] = cancel
	client := m.catalogClient
	m.mu.Unlock()
	var plan, session string
	var err error
	var cache map[string][]byte
	var count int
	switch {
	case !retained:
		cache, count, err = loadCatalog(ctx, client, i)
	case o["provider"] == "windscribe":
		plan, session, err = m.syncWindPlan(ctx, i, logout)
	case client != nil:
		plan, session, err = syncProtonPlan(ctx, client, i, logout)
	default:
		err = errPlanSync
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	defer delete(m.syncing, i.Name)
	current := m.instances[i.Name]
	if m.closed || current.Kind != VPN || current.Options["planSession"] != o["planSession"] || current.Options["profile"] != o["profile"] || current.Options["revoked"] != o["revoked"] {
		return errPlanSync
	}
	current.Options = maps.Clone(current.Options)
	dest := current.Options
	if logout {
		if err == errSessionKept {
			return err
		}
		for _, k := range []string{"planSession", "planHours", "planStatus", "planAttempt", "planLimit", "planUsed"} {
			delete(dest, k)
		}
		if e := m.storeSync(current); e != nil {
			return e
		}
		if err != nil && !errors.Is(err, errSessionExpired) {
			return errRemoteLogout
		}
		return nil
	}
	now := strconv.FormatInt(time.Now().Unix(), 10)
	dest["planAttempt"] = now
	if retained {
		// A refresh token may rotate even if fetching the directory then fails.
		if session != "" {
			dest["planSession"] = session
		}
		if err == nil {
			peers, e := wgPlanPeers(plan)
			if e != nil {
				err = e
			} else {
				count = len(peers)
				dest["plan"] = plan
				dest["planUsed"], dest["planLimit"] = i.Options["planUsed"], i.Options["planLimit"]
			}
		}
	}
	if err == nil {
		if !retained && i.Options["planFeed"] != "" {
			dest["planFeed"] = i.Options["planFeed"]
		}
		dest["planUpdated"], dest["planServers"], dest["planStatus"] = now, strconv.Itoa(count), "ok"
	} else if errors.Is(err, errSessionExpired) {
		dest["planStatus"] = "expired"
	} else {
		dest["planStatus"] = "error"
	}
	if e := m.storeSync(current); e != nil {
		// Keep the retry limit and a rotated refresh token in memory until a save succeeds.
		kept := m.instances[i.Name]
		kept.Options = maps.Clone(kept.Options)
		kept.Options["planAttempt"], kept.Options["planStatus"] = now, "error"
		if session != "" {
			kept.Options["planSession"] = session
		}
		m.instances[i.Name] = kept
		return e
	}
	if err == nil {
		if cache != nil {
			m.catalogs = maps.Clone(m.catalogs)
			if m.catalogs == nil {
				m.catalogs = make(map[string][]byte)
			}
			maps.Copy(m.catalogs, cache)
		}
		return nil
	}
	if dest["planStatus"] == "expired" {
		if notify != nil {
			go notify(i.Name)
		}
		return errSessionExpired
	}
	return errPlanSync
}
func (m *Manager) storeSync(i Instance) error {
	if err := validatePlan(i); err != nil {
		return err
	}
	if err := m.persist(i, false); err != nil {
		return err
	}
	m.instances[i.Name] = i
	return nil
}

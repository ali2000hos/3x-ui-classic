package coremgr

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var errPlan = errors.New("use a verified account server list for this WireGuard profile")
var errPlanRefresh = errors.New("stop the login-created WireGuard profile and sign in to the same account to refresh")
var planFields = []string{"plan", "planOwner", "planUpdated", "planServers", "planFeed", "planSession", "planHours", "planStatus", "planAttempt", "planUsed", "planLimit"}

func planMethod(i Instance) bool {
	p, method := ProviderOf(i)
	return i.Kind == VPN && (p == "proton" && (method == "wireguard" || method == "wg-tcp") || p == "windscribe" && method == "wireguard")
}
func planID(owner string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(owner)))))
}

// Server lists and account bindings are vault-only, never editable form fields.
func planMetadata(i Instance) (int, int64) {
	count, _ := strconv.Atoi(i.Options["planServers"])
	updated, _ := strconv.ParseInt(i.Options["planUpdated"], 10, 64)
	return count, updated
}
func validatePlan(i Instance) error {
	o := i.Options
	if o["plan"] == "" {
		if o["planOwner"] != "" || o["planSession"] != "" || ((o["planServers"] != "" || o["planUpdated"] != "") && o["planAttempt"] == "") {
			return errPlan
		}
		return nil
	}
	count, updated := planMetadata(i)
	if !planMethod(i) || o["accountID"] == "" || len(o["plan"]) > 4<<20 || count <= 0 || updated <= 0 || len(o["planOwner"]) != 64 {
		return errPlan
	}
	if list, err := wgPlanPeers(o["plan"]); err == nil && len(list) == count {
		return nil
	}
	return errPlan
}
func refreshable(old, i Instance) bool {
	return old.Options["planSession"] == "" && planMethod(old) && !old.Enabled && old.Port == i.Port && old.Version == i.Version && old.Kind == i.Kind && old.Options["provider"] == i.Options["provider"] && old.Options["method"] == i.Options["method"] && old.Options["plan"] != ""
}

func (m *Manager) checkPlanSave(action string, i Instance) error {
	if !planMethod(i) {
		return errPlan
	}
	if action == "providerCreate" {
		return m.CheckProviderCreate(i)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || action != "providerRefresh" || !refreshable(m.instances[i.Name], i) {
		return errPlanRefresh
	}
	return nil
}
func (m *Manager) existingPlanProfile(i Instance, owner string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !planMethod(i) || !valid.MatchString(i.Name) || strings.TrimSpace(owner) == "" {
		return "", errPlan
	}
	old, exists := m.instances[i.Name]
	if !exists {
		return "", nil
	}
	if !refreshable(old, i) || old.Options["planOwner"] != planID(owner) {
		return "", errPlanRefresh
	}
	return old.Options["profile"], nil
}
func (m *Manager) savePlan(action string, i Instance, owner string, count int) (string, error) {
	if strings.TrimSpace(owner) == "" || count < 1 || !planMethod(i) || i.Options["plan"] == "" {
		return "", errPlan
	}
	i.Options = maps.Clone(i.Options)
	i.Options["planOwner"] = planID(owner)
	i.Options["planServers"] = strconv.Itoa(count)
	i.Options["planUpdated"] = strconv.FormatInt(time.Now().Unix(), 10)
	switch action {
	case "providerCreate":
		return m.confirmedAction("create", i, true, false, true)
	case "providerRefresh":
		return m.confirmedAction("edit", i, true, false, true)
	}
	return "", errPlan
}

func applyPlanFields(old Instance, x *Instance, save bool) error {
	if save {
		if old.Kind != "" {
			if !refreshable(old, *x) || old.Options["planOwner"] != x.Options["planOwner"] || old.Options["profile"] != x.Options["profile"] {
				return errPlanRefresh
			}
			// Refreshing eligibility never changes the manual route or account labels.
			updated := maps.Clone(old.Options)
			for _, key := range planFields {
				updated[key] = x.Options[key]
			}
			*x = old
			x.Options = updated
		}
		return nil
	}
	for _, key := range planFields {
		if _, present := x.Options[key]; present {
			return errPlan
		}
	}
	if old.Options["plan"] != "" || old.Options["planHours"] != "" || old.Options["planAttempt"] != "" {
		if old.Options["plan"] != "" && (x.Options["profile"] != "" || x.Options["extra"] != "") {
			return errPlanRefresh
		}
		if old.Options["plan"] == "" && (x.Options["profile"] != "" || x.Options["extra"] != "") {
			return nil
		}
		for _, key := range planFields {
			x.Options[key] = old.Options[key]
		}
	}
	return nil
}

var errWGPlan = errors.New("no authorized WireGuard servers for this selection")

type wgPlanPeer struct {
	RelayLocation
	Port uint16
	Key  string
}

func (p wgPlanPeer) valid() bool {
	return providerPublicIP(p.Host) && p.Port != 0 && nordWireGuardKey(p.Key) && len(p.Country) == 2 && strings.Trim(p.Country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" && len(p.City) <= 96 && strings.IndexFunc(p.City, unicode.IsControl) < 0
}

func wgPlanPeers(raw string) ([]wgPlanPeer, error) {
	var list []wgPlanPeer
	if len(raw) == 0 || len(raw) > 4<<20 || !providerJSON(raw, &list) || len(list) == 0 {
		return nil, errWGPlan
	}
	for _, p := range list {
		if !p.valid() {
			return nil, errWGPlan
		}
	}
	return list, nil
}

// PlanLocations exposes only the same relay fields shown at sign-in.
func (m *Manager) PlanLocations(ref Instance) (string, error) {
	m.mu.Lock()
	i := m.instances[ref.Name]
	closed := m.closed
	m.mu.Unlock()
	if closed || ref.Kind != VPN || !planMethod(i) || i.Options["revoked"] != "" || ref.Options["accountID"] == "" || i.Options["accountID"] != ref.Options["accountID"] {
		return "", errPlan
	}
	return wgPlanLocations(i.Options["plan"], true)
}

func wgPlanLocations(raw string, locations bool) (string, error) {
	list, err := wgPlanPeers(raw)
	if err != nil {
		return "", err
	}
	out := make([]any, 0, len(list))
	for _, p := range list {
		if locations {
			out = append(out, p.RelayLocation)
		} else {
			out = append(out, p.Host)
		}
	}
	b, err := json.Marshal(out)
	return string(b), err
}

func (p wgPlanPeer) endpoint(method string) (string, string) {
	target := p.Host + ":" + strconv.Itoa(int(p.Port))
	if method == "wg-tcp" {
		return target, `{"endpoint":"` + target + `"}`
	}
	return target, ""
}

func wgPlanExit(i Instance, skip map[string]bool) (Instance, string, error) {
	current, err := dynamicWGPeer(i)
	if err != nil || !planMethod(i) {
		return Instance{}, "", errWGPlan
	}
	list, err := wgPlanPeers(i.Options["plan"])
	if err != nil {
		return Instance{}, "", err
	}
	var chosen wgPlanPeer
	n := 0
	for _, p := range list {
		if skip[p.Host] {
			continue
		}
		if p.Host == current {
			if n == 0 {
				chosen = p
			}
			continue
		}
		n++
		if rand.IntN(n) == 0 {
			chosen = p
		}
	}
	if chosen.Host == "" {
		return Instance{}, "", errWGPlan
	}
	target, extra := chosen.endpoint(i.Options["method"])
	// dynamicTarget reuses the running tunnel by address. A refreshed
	// catalog can reassign an address to a different peer or transport.
	if chosen.Host == current {
		ep, _, _ := providerWireGuard(i.Options["profile"])
		peer := ep["peers"].([]any)[0].(map[string]any)
		if peer["public_key"] != chosen.Key || peer["port"] != int(chosen.Port) || i.Options["extra"] != extra {
			return Instance{}, "", errWGPlan
		}
	}
	i.Options = maps.Clone(i.Options)
	for _, k := range planFields {
		delete(i.Options, k)
	}
	return replaceWGPeer(i, chosen.RelayLocation, target, chosen.Key, extra)
}

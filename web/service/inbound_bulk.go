package service

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// BulkClientsRequest is one action on the ticked clients of an inbound.
type BulkClientsRequest struct {
	Emails   []string `form:"emails" json:"emails"`
	Action   string   `form:"action" json:"action"`     // enable, disable, delete, deleteAll, flow or adjust
	Revision string   `form:"revision" json:"revision"` // required for deleteAll
	Flow     string   `form:"flow" json:"flow"`
	// for adjust; negative values take away
	AddDays  int   `form:"addDays" json:"addDays"`
	AddBytes int64 `form:"addBytes" json:"addBytes"`
}

// BulkClientsResult counts what changed and lists the clients left alone.
type BulkClientsResult struct {
	Changed   int            `json:"changed"`
	Skipped   []string       `json:"skipped"`
	RowErrors map[int]string `json:"rowErrors,omitempty"`
}

// flowFits reports whether the clients of this inbound can carry an XTLS flow.
func flowFits(inbound *model.Inbound) bool {
	var stream struct {
		Network  string `json:"network"`
		Security string `json:"security"`
	}
	json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	return inbound.Protocol == model.VLESS && VLESSFlowAllowed(stream.Network, stream.Security, settings)
}

// VLESSFlowAllowed reports whether clients of a VLESS inbound can use XTLS Vision: raw TCP
// with TLS or REALITY, or XHTTP when VLESS encryption takes the place of the outer layer.
func VLESSFlowAllowed(network, security string, settings map[string]any) bool {
	switch network {
	case "tcp", "raw":
		return security == "tls" || security == "reality"
	case "xhttp":
		for _, key := range []string{"encryption", "decryption"} {
			if value, _ := settings[key].(string); value != "" && value != "none" {
				return true
			}
		}
	}
	return false
}

// adjustLimits moves the expiry and the quota of a client. Unlimited stays unlimited, a
// delayed start (negative expiry) gets a longer or shorter window, and nothing is
// reduced to zero, which would mean unlimited.
func adjustLimits(client map[string]any, req *BulkClientsRequest) bool {
	changed := false
	expiry, _ := client["expiryTime"].(float64)
	if add := float64(req.AddDays) * 86400000; add != 0 {
		if expiry > 0 && expiry+add > 0 {
			client["expiryTime"], changed = expiry+add, true
		} else if expiry < 0 && expiry-add < 0 {
			client["expiryTime"], changed = expiry-add, true
		}
	}
	total, _ := client["totalGB"].(float64)
	if add := float64(req.AddBytes); add != 0 && total > 0 && total+add > 0 {
		client["totalGB"], changed = total+add, true
	}
	return changed
}

// usedUp reports whether the client ran out of time or traffic.
func usedUp(client map[string]any, stat xray.ClientTraffic) bool {
	total, _ := client["totalGB"].(float64)
	expiry, _ := client["expiryTime"].(float64)
	return (total > 0 && float64(stat.Up+stat.Down) >= total) ||
		(expiry > 0 && int64(expiry) <= time.Now().UnixMilli())
}

// editClient applies the action to one stored client and reports whether it changed.
func editClient(client map[string]any, req *BulkClientsRequest) bool {
	switch req.Action {
	case "enable", "disable":
		enable := req.Action == "enable"
		if client["enable"] == enable {
			return false
		}
		client["enable"] = enable
	case "flow":
		if current, _ := client["flow"].(string); current == req.Flow {
			return false
		}
		client["flow"] = req.Flow
	case "adjust":
		return adjustLimits(client, req)
	}
	return true
}

// BulkClients changes several clients of one inbound with a single save. Clients that
// carry a reverse tunnel are skipped: one wrong tick would cut everyone behind them.
func (s *InboundService) BulkClients(inboundId int, req *BulkClientsRequest) (*BulkClientsResult, bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	inbound, err := s.GetInbound(inboundId)
	if err != nil {
		return nil, false, err
	}
	switch req.Action {
	case "deleteAll":
		// A replaced client may reuse the same email between confirmation and save.
		if req.Revision == "" || req.Revision != inbound.Revision {
			return nil, false, common.NewError("client selection changed; refresh and try again")
		}
	case "enable", "disable", "delete":
	case "adjust":
		if req.AddDays == 0 && req.AddBytes == 0 {
			return nil, false, common.NewError("nothing to add")
		}
	case "flow":
		if !slices.Contains([]string{"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"}, req.Flow) {
			return nil, false, common.NewError("unknown flow:", req.Flow)
		}
		if req.Flow != "" && !flowFits(inbound) {
			return nil, false, common.NewError("this inbound cannot carry a flow")
		}
	default:
		return nil, false, common.NewError("unknown action:", req.Action)
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
		return nil, false, err
	}
	clients, ok := settings["clients"].([]any)
	if !ok {
		return nil, false, common.NewError("inbound has no client list")
	}
	wanted := map[string]bool{}
	for _, email := range req.Emails {
		if email != "" {
			wanted[email] = true
		}
	}

	db := database.GetDB()
	var stats []xray.ClientTraffic
	if err := db.Where("inbound_id = ?", inboundId).Find(&stats).Error; err != nil {
		return nil, false, err
	}
	statByEmail := map[string]xray.ClientTraffic{}
	for _, stat := range stats {
		statByEmail[stat.Email] = stat
	}

	type change struct {
		email     string
		wasActive bool
		client    map[string]any // nil once deleted
		revived   bool           // switched on again because it has time and traffic once more
		before    model.Client
	}
	result := &BulkClientsResult{Skipped: []string{}}
	var changes []change
	kept := make([]any, 0, len(clients))
	for _, entry := range clients {
		client, _ := entry.(map[string]any)
		email, _ := client["email"].(string)
		if !wanted[email] {
			kept = append(kept, entry)
			continue
		}
		stat, hasStat := statByEmail[email]
		wasActive := client["enable"] == true && (!hasStat || stat.Enable)
		blocked := hasStat && !stat.Enable && usedUp(client, stat)
		before := clientOfMap(client)
		if client["reverse"] != nil || !editClient(client, req) {
			result.Skipped = append(result.Skipped, email)
			kept = append(kept, entry)
			continue
		}
		client["updated_at"] = time.Now().UnixMilli()
		if req.Action == "delete" || req.Action == "deleteAll" {
			changes = append(changes, change{email: email, wasActive: wasActive})
			continue
		}
		revived := req.Action == "adjust" && blocked && !usedUp(client, stat)
		if revived {
			client["enable"] = true
		}
		kept = append(kept, entry)
		changes = append(changes, change{email, wasActive, client, revived, before})
	}
	if len(changes) == 0 {
		return result, false, nil
	}
	// Removing every client must be an explicit, confirmed action. The
	// supplied names are a snapshot: never delete newly added clients.
	if req.Action == "deleteAll" && len(wanted) != len(changes) {
		return nil, false, common.NewError("client selection changed; refresh and try again")
	}
	disableEmpty := req.Action == "deleteAll" && len(kept) == 0
	if len(kept) == 0 && inbound.Protocol != model.WireGuard && !disableEmpty {
		return nil, false, common.NewError("no client remained in Inbound")
	}
	settings["clients"] = kept
	newSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return nil, false, err
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		var emails []string
		var history []model.ClientChange
		for _, c := range changes {
			emails = append(emails, c.email)
			if c.client == nil {
				continue
			}
			history = append(history, clientChanges(c.before, clientOfMap(c.client))...)
			if req.Action != "adjust" {
				continue
			}
			total, _ := c.client["totalGB"].(float64)
			expiry, _ := c.client["expiryTime"].(float64)
			columns := map[string]any{"total": int64(total), "expiry_time": int64(expiry)}
			if c.revived {
				columns["enable"] = true
			}
			if err := tx.Model(xray.ClientTraffic{}).Where("email = ?", c.email).Updates(columns).Error; err != nil {
				return err
			}
		}
		for batch := range slices.Chunk(history, 64) {
			recordChanges(tx, batch)
		}
		for _, batch := range chunkStrings(emails, sqliteMaxVars-1) {
			switch req.Action {
			case "delete", "deleteAll":
				if err := dropClientExtras(tx, batch...); err != nil {
					return err
				}
				if err := tx.Where("email IN ?", batch).Delete(xray.ClientTraffic{}).Error; err != nil {
					return err
				}
				if err := tx.Where("client_email IN ?", batch).Delete(model.InboundClientIps{}).Error; err != nil {
					return err
				}
			case "enable", "disable":
				if err := tx.Model(xray.ClientTraffic{}).Where("email IN ?", batch).Update("enable", req.Action == "enable").Error; err != nil {
					return err
				}
			}
		}
		updates := map[string]any{"settings": string(newSettings)}
		if disableEmpty {
			updates["enable"] = false
		}
		return tx.Model(model.Inbound{}).Where("id = ?", inboundId).Updates(updates).Error
	})
	if err != nil {
		return nil, false, err
	}
	result.Changed = len(changes)

	if !inbound.Enable {
		return result, false, nil
	}
	if inbound.Protocol == model.SingBox {
		return result, false, syncSing(inbound.Id, false)
	}
	if inbound.Protocol == model.Mieru {
		return result, false, syncTrust(inbound.Id)
	}
	if disableEmpty || inbound.Protocol == model.TrustTunnel || inbound.Protocol == model.AmneziaWG || inbound.Protocol == model.WireGuard || inbound.Protocol == model.TUIC || inbound.Protocol == model.MTProto {
		return result, true, nil
	}
	needRestart := false
	s.xrayApi.Init(currentCore().GetAPIPort())
	defer s.xrayApi.Close()
	for _, c := range changes {
		// new limits alone change nothing in the running core
		if req.Action == "adjust" && !c.revived {
			continue
		}
		if c.wasActive {
			err := s.xrayApi.RemoveUser(inbound.Tag, c.email)
			if err != nil && !strings.Contains(err.Error(), "not found") {
				logger.Debug("Error in deleting client by api:", err)
				needRestart = true
			}
		}
		// a client that was out of the core stays out, unless this action switched it on
		back := c.wasActive || c.revived || req.Action == "enable"
		if c.client == nil || c.client["enable"] != true || !back {
			continue
		}
		user := withCipher(c.client, settings)
		for _, key := range []string{"id", "auth", "security", "flow", "password"} {
			if _, ok := user[key]; !ok {
				user[key] = ""
			}
		}
		if err := s.xrayApi.AddUser(string(inbound.Protocol), inbound.Tag, user); err != nil {
			logger.Debug("Error in adding client by api:", err)
			needRestart = true
		}
	}
	return result, needRestart || s.needsLock(database.GetDB(), inboundId), nil
}

// ImportClients adds the clients of an exported list that this panel does not have yet,
// with their traffic counters. Existing clients are never touched.
func (s *InboundService) ImportClients(inboundId int, data string) (*BulkClientsResult, bool, error) {
	var list struct {
		Protocol model.Protocol   `json:"protocol"`
		Method   string           `json:"method"`
		Clients  []map[string]any `json:"clients"`
	}
	if err := json.Unmarshal([]byte(data), &list); err != nil {
		return nil, false, err
	}
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	inbound, err := s.GetInbound(inboundId)
	if err != nil {
		return nil, false, err
	}
	var settings struct {
		Method string `json:"method"`
	}
	json.Unmarshal([]byte(inbound.Settings), &settings)
	// credentials of one protocol or cipher do not work on another
	if list.Protocol != inbound.Protocol || list.Method != settings.Method {
		return nil, false, common.NewError("these clients come from a different protocol or cipher:", list.Protocol, list.Method)
	}
	emails, err := s.getAllEmails()
	if err != nil {
		return nil, false, err
	}
	taken := map[string]bool{}
	for _, email := range emails {
		taken[strings.ToLower(email)] = true
	}

	result := &BulkClientsResult{Skipped: []string{}, RowErrors: map[int]string{}}
	var fresh []map[string]any
	counters := map[string]xray.ClientTraffic{}
	allowFlow := flowFits(inbound)
	for i, client := range list.Clients {
		email, _ := client["email"].(string)
		raw, _ := json.Marshal(client)
		var parsed model.Client
		var used struct {
			Up, Down, AllTime, LastOnline int64
			ResetCount                    int
		}
		reason := ""
		switch {
		case email == "" || checkClientName("email", email) != nil:
			reason = "invalid email"
		case taken[strings.ToLower(email)]:
			reason = "duplicate email"
		case client["reverse"] != nil:
			reason = "reverse tunnel"
		case json.Unmarshal(raw, &parsed) != nil || checkClientName("subscription id", parsed.SubID) != nil:
			reason = "invalid client"
		case json.Unmarshal(raw, &used) != nil || used.Up < 0 || used.Down < 0 || used.AllTime < 0 || used.LastOnline < 0 || used.ResetCount < 0:
			reason = "invalid usage"
		case model.IsHysteria(inbound.Protocol):
			if parsed.Auth == "" {
				reason = "missing credential"
			}
		case s.getClientPrimaryKey(inbound.Protocol, parsed) == "":
			reason = "missing credential"
		}
		if reason != "" {
			result.Skipped = append(result.Skipped, email)
			result.RowErrors[i+1] = reason
			continue
		}
		taken[strings.ToLower(email)] = true
		for _, key := range []string{"up", "down", "allTime", "lastOnline", "resetCount"} {
			delete(client, key)
		}
		if !allowFlow {
			delete(client, "flow")
		}
		counters[email] = xray.ClientTraffic{Up: used.Up, Down: used.Down, AllTime: used.AllTime, LastOnline: used.LastOnline, ResetCount: used.ResetCount}
		fresh = append(fresh, client)
	}
	if len(fresh) == 0 {
		return result, false, nil
	}
	added, err := json.Marshal(map[string]any{"clients": fresh})
	if err != nil {
		return nil, false, err
	}
	needRestart, err := s.addClientsLocked(&model.Inbound{Id: inboundId, Settings: string(added)}, counters)
	if err != nil {
		return nil, false, err
	}
	result.Changed = len(fresh)
	return result, needRestart, nil
}

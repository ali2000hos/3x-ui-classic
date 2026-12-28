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
	Emails []string `form:"emails" json:"emails"`
	Action string   `form:"action" json:"action"` // enable, disable, delete or flow
	Flow   string   `form:"flow" json:"flow"`
}

// BulkClientsResult counts what changed and lists the clients left alone.
type BulkClientsResult struct {
	Changed int      `json:"changed"`
	Skipped []string `json:"skipped"`
}

// flowFits reports whether the clients of this inbound can carry an XTLS flow.
func flowFits(inbound *model.Inbound) bool {
	var stream struct {
		Network  string `json:"network"`
		Security string `json:"security"`
	}
	json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	return inbound.Protocol == model.VLESS && (stream.Network == "tcp" || stream.Network == "raw") &&
		(stream.Security == "tls" || stream.Security == "reality")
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
	}
	return true
}

// BulkClients changes several clients of one inbound with a single save. Clients that
// carry a reverse tunnel are skipped: one wrong tick would cut everyone behind them.
func (s *InboundService) BulkClients(inboundId int, req *BulkClientsRequest) (*BulkClientsResult, bool, error) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil {
		return nil, false, err
	}
	switch req.Action {
	case "enable", "disable", "delete":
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
		if client["reverse"] != nil || !editClient(client, req) {
			result.Skipped = append(result.Skipped, email)
			kept = append(kept, entry)
			continue
		}
		client["updated_at"] = time.Now().UnixMilli()
		if req.Action == "delete" {
			changes = append(changes, change{email: email, wasActive: wasActive})
			continue
		}
		kept = append(kept, entry)
		changes = append(changes, change{email, wasActive, client})
	}
	if len(changes) == 0 {
		return result, false, nil
	}
	if len(kept) == 0 {
		return nil, false, common.NewError("no client remained in Inbound")
	}
	settings["clients"] = kept
	newSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return nil, false, err
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		for _, c := range changes {
			if c.client == nil {
				if err := s.DelClientStat(tx, c.email); err != nil {
					return err
				}
				if err := s.DelClientIPs(tx, c.email); err != nil {
					return err
				}
				continue
			}
			if req.Action == "enable" || req.Action == "disable" {
				err := tx.Model(xray.ClientTraffic{}).Where("email = ?", c.email).
					Update("enable", c.client["enable"]).Error
				if err != nil {
					return err
				}
			}
		}
		return tx.Model(model.Inbound{}).Where("id = ?", inboundId).Update("settings", string(newSettings)).Error
	})
	if err != nil {
		return nil, false, err
	}
	result.Changed = len(changes)

	if !inbound.Enable {
		return result, false, nil
	}
	needRestart := false
	s.xrayApi.Init(p.GetAPIPort())
	defer s.xrayApi.Close()
	for _, c := range changes {
		if c.wasActive {
			err := s.xrayApi.RemoveUser(inbound.Tag, c.email)
			if err != nil && !strings.Contains(err.Error(), "not found") {
				logger.Debug("Error in deleting client by api:", err)
				needRestart = true
			}
		}
		if c.client == nil || c.client["enable"] != true {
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
	return result, needRestart, nil
}

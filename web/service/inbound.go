// Package service provides business logic services for the 3x-ui web panel,
// including inbound/outbound management, user administration, settings, and Xray integration.
package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgkern"
	"maps"
	"reflect"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"google.golang.org/grpc/status"
	"gorm.io/gorm"
)

// inboundWrites serialises the writers of inbound settings: each reads them, changes them and
// writes the whole list back, and checks ports and e-mails in between. None of the holders
// calls another of them or restarts the core.
var inboundWrites sync.Mutex

// InboundService provides business logic for managing Xray inbound configurations.
// It handles CRUD operations for inbounds, client management, traffic monitoring,
// and integration with the Xray API for real-time updates.
type InboundService struct {
	xrayApi xray.XrayAPI
}

type CopyClientsResult struct {
	Added   []string `json:"added"`
	Skipped []string `json:"skipped"`
	Errors  []string `json:"errors"`
}

// GetInbounds retrieves all inbounds for a specific user.
// Returns a slice of inbound models with their associated client statistics.
func (s *InboundService) GetInbounds(userId int) ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Preload("ClientStats").Where("user_id = ?", userId).Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	// Enrich client stats with UUID/SubId from inbound settings
	for _, inbound := range inbounds {
		inbound.Revision = inboundRevision(*inbound)
		clients, _ := s.GetClients(inbound)
		if len(clients) == 0 || len(inbound.ClientStats) == 0 {
			continue
		}
		// Build a map email -> client
		cMap := make(map[string]model.Client, len(clients))
		for _, c := range clients {
			cMap[strings.ToLower(c.Email)] = c
		}
		for i := range inbound.ClientStats {
			email := strings.ToLower(inbound.ClientStats[i].Email)
			if c, ok := cMap[email]; ok {
				inbound.ClientStats[i].UUID = c.ID
				inbound.ClientStats[i].SubId = c.SubID
			}
		}
	}
	return inbounds, nil
}

// GetAllInbounds retrieves all inbounds from the database.
// Returns a slice of all inbound models with their associated client statistics.
func (s *InboundService) GetAllInbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Preload("ClientStats").Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	// Enrich client stats with UUID/SubId from inbound settings
	for _, inbound := range inbounds {
		clients, _ := s.GetClients(inbound)
		if len(clients) == 0 || len(inbound.ClientStats) == 0 {
			continue
		}
		cMap := make(map[string]model.Client, len(clients))
		for _, c := range clients {
			cMap[strings.ToLower(c.Email)] = c
		}
		for i := range inbound.ClientStats {
			email := strings.ToLower(inbound.ClientStats[i].Email)
			if c, ok := cMap[email]; ok {
				inbound.ClientStats[i].UUID = c.ID
				inbound.ClientStats[i].SubId = c.SubID
			}
		}
	}
	return inbounds, nil
}

func (s *InboundService) GetInboundsByTrafficReset(period string) ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("traffic_reset = ?", period).Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	return inbounds, nil
}

// apiPortOf returns the port of the template's "api" inbound, or 0.
func apiPortOf(template string) int {
	var config struct {
		Inbounds []struct {
			Tag  string `json:"tag"`
			Port int    `json:"port"`
		} `json:"inbounds"`
	}
	_ = json.Unmarshal([]byte(template), &config)
	for _, inbound := range config.Inbounds {
		if inbound.Tag == "api" {
			return inbound.Port
		}
	}
	return 0
}

// checkPortExist reports whether another listener already holds one of these transports on the port.
func (s *InboundService) checkPortExist(bind bindAddr, port int, ignoreId int, bits transportBits) (bool, error) {
	// the core's own API listens on loopback; a second listener there stops the core
	if listenOverlaps(bindAddr{listen: "127.0.0.1"}, bind) {
		template, err := (&SettingService{}).GetXrayConfigTemplate()
		if err == nil && bits&transportTCP != 0 && port == apiPortOf(template) {
			return true, nil
		}
	}
	if bits&transportTCP != 0 && listenOverlaps(bindAddr{listen: "127.0.0.1"}, bind) {
		var reserved int64
		err := database.GetDB().Model(&model.Inbound{}).Where("protocol=? AND id<>? AND json_extract(CASE WHEN json_valid(settings) THEN settings END,'$.metricsPort')=?", model.TrustTunnel, ignoreId, port).Count(&reserved).Error
		if err != nil || reserved > 0 {
			return reserved > 0, err
		}
	}
	if used, err := singPortInUse(port, ignoreId); used || err != nil {
		return used, err
	}
	owner, err := portOwner(bind, port, ignoreId, bits)
	return owner != nil, err
}

// portOwner returns an inbound whose listener already holds one of these transports on
// listen:port, or nil.
func portOwner(bind bindAddr, port int, ignoreId int, bits transportBits) (*model.Inbound, error) {
	db := database.GetDB().Model(model.Inbound{}).Where("port = ?", port)
	if ignoreId > 0 {
		db = db.Where("id != ?", ignoreId)
	}
	var others []model.Inbound
	if err := db.Find(&others).Error; err != nil {
		return nil, err
	}
	for i := range others {
		if listenOverlaps(bind, inboundBind(&others[i])) && inboundTransports(&others[i])&bits != 0 {
			return &others[i], nil
		}
	}
	return nil, nil
}

// portTakenError names what holds the port, so the admin need not search for it.
func portTakenError(bind bindAddr, port int, ignoreId int, bits transportBits) error {
	if used, err := singPortInUse(port, ignoreId); used || err != nil {
		return fmt.Errorf("port %d reserved by sing-box or unavailable", port)
	}
	owner, err := portOwner(bind, port, ignoreId, bits)
	if err != nil || owner == nil {
		return common.NewError(fmt.Sprintf("Port already exists: %d (used by the Xray API)", port))
	}
	return common.NewError(fmt.Sprintf("Port already exists: %d, used by inbound %q (#%d, %s, tag %s)",
		port, owner.Remark, owner.Id, owner.Protocol, owner.Tag))
}

func (s *InboundService) GetClients(inbound *model.Inbound) ([]model.Client, error) {
	settings := map[string][]model.Client{}
	json.Unmarshal([]byte(inbound.Settings), &settings)
	if settings == nil {
		return nil, fmt.Errorf("setting is null")
	}

	clients := settings["clients"]
	if clients == nil {
		return nil, nil
	}
	return clients, nil
}

func (s *InboundService) getAllEmails() ([]string, error) {
	db := database.GetDB()
	var emails []string
	err := db.Raw(`
		SELECT JSON_EXTRACT(client.value, '$.email')
		FROM inbounds,
			JSON_EACH(JSON_EXTRACT(inbounds.settings, '$.clients')) AS client
		`).Scan(&emails).Error
	if err != nil {
		return nil, err
	}
	return emails, nil
}

func (s *InboundService) checkEmailsExistForClients(clients []model.Client) (string, error) {
	allEmails, err := s.getAllEmails()
	if err != nil {
		return "", err
	}
	seen := make(map[string]bool, len(allEmails)+len(clients))
	for _, email := range allEmails {
		seen[strings.ToLower(email)] = true
	}
	for _, client := range clients {
		if client.Email == "" {
			continue
		}
		key := strings.ToLower(client.Email)
		if seen[key] {
			return client.Email, nil
		}
		seen[key] = true
	}
	return "", nil
}

func (s *InboundService) checkEmailExistForInbound(inbound *model.Inbound) (string, error) {
	clients, err := s.GetClients(inbound)
	if err != nil {
		return "", err
	}
	return s.checkEmailsExistForClients(clients)
}

// checkPortZero refuses port 0 unless Listen is a Unix socket path, the only listener
// for which the core needs no port.
func checkPortZero(listen string, port int) error {
	if port != 0 || strings.HasPrefix(listen, "/") || strings.HasPrefix(listen, "@") {
		return nil
	}
	return common.NewError("Port 0 needs a Unix socket path in Listen IP")
}

// AddInbound creates a new inbound configuration.
// It validates port uniqueness, client email uniqueness, and required fields,
// then saves the inbound to the database and optionally adds it to the running Xray instance.
// Returns the created inbound, whether Xray needs restart, and any error.
func (s *InboundService) AddInbound(inbound *model.Inbound) (*model.Inbound, bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	inbound.Id = 0 // a posted id would overwrite that inbound
	if err := prepareInboundVPN(nil, inbound); err != nil {
		return inbound, false, err
	}
	inbound.Settings = freeTunnelClients(inbound.Settings)
	if err := checkRealityFinalMask(inbound.StreamSettings); err != nil {
		return inbound, false, err
	}
	if err := checkPortZero(inbound.Listen, inbound.Port); err != nil {
		return inbound, false, err
	}
	if err := checkNewSocket(inbound, nil); err != nil {
		return inbound, false, err
	}
	exist, err := s.checkPortExist(inboundBind(inbound), inbound.Port, 0, inboundTransports(inbound))
	if err != nil {
		return inbound, false, err
	}
	if exist {
		return inbound, false, portTakenError(inboundBind(inbound), inbound.Port, 0, inboundTransports(inbound))
	}
	if _, err := transportCheck(inbound); err != nil {
		return inbound, false, err
	}
	if err := checkCertificates("", inbound.StreamSettings); err != nil {
		return inbound, false, err
	}
	if err := checkObfsPassword("", inbound.StreamSettings); err != nil {
		return inbound, false, err
	}
	if inbound.Protocol == model.AmneziaWG {
		if inbound.Settings, err = prepareAWG("", inbound.Settings); err != nil {
			return inbound, false, err
		}
	} else if inbound.Protocol == model.WireGuard {
		if inbound.Settings, err = prepareWireguard("", inbound.Settings); err != nil {
			return inbound, false, err
		}
	}
	if err := checkOpenProxy(&model.Inbound{}, inbound); err != nil {
		return inbound, false, err
	}
	if clients, err := s.GetClients(inbound); err == nil {
		if err := s.checkDestinations(clients, nil); err != nil {
			return inbound, false, err
		}
	}
	if err := checkInboundSettings(inbound.Protocol, "", inbound.Settings); err != nil {
		return inbound, false, err
	}
	if inbound.Tag, err = s.freeTag(inbound.Tag, 0); err != nil {
		return inbound, false, err
	}

	if err := checkInboundLoads(nil, inbound); err != nil {
		return inbound, false, err
	}

	existEmail, err := s.checkEmailExistForInbound(inbound)
	if err != nil {
		return inbound, false, err
	}
	if existEmail != "" {
		return inbound, false, common.NewError("Duplicate email:", existEmail)
	}

	clients, err := s.GetClients(inbound)
	if err != nil {
		return inbound, false, err
	}

	// Ensure created_at and updated_at on clients in settings
	if len(clients) > 0 {
		var settings map[string]any
		if err2 := json.Unmarshal([]byte(inbound.Settings), &settings); err2 == nil && settings != nil {
			now := time.Now().Unix() * 1000
			updatedClients := make([]model.Client, 0, len(clients))
			for _, c := range clients {
				if c.CreatedAt == 0 {
					c.CreatedAt = now
				}
				c.UpdatedAt = now
				updatedClients = append(updatedClients, c)
			}
			settings["clients"] = updatedClients
			if bs, err3 := json.MarshalIndent(settings, "", "  "); err3 == nil {
				inbound.Settings = string(bs)
			} else {
				logger.Debug("Unable to marshal inbound settings with timestamps:", err3)
			}
		} else if err2 != nil {
			logger.Debug("Unable to parse inbound settings for timestamps:", err2)
		}
	}

	// Secure client ID
	for _, client := range clients {
		switch inbound.Protocol {
		case "trojan":
			if client.Password == "" {
				return inbound, false, common.NewError("empty client ID")
			}
		case "shadowsocks":
			if client.Email == "" {
				return inbound, false, common.NewError("empty client ID")
			}
		case "hysteria", "hysteria2":
			if client.Auth == "" {
				return inbound, false, common.NewError("empty client ID")
			}
		default:
			if client.ID == "" {
				return inbound, false, common.NewError("empty client ID")
			}
		}
	}

	db := database.GetDB()
	tx := db.Begin()
	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
		}
	}()

	err = tx.Save(inbound).Error
	if err == nil {
		if len(inbound.ClientStats) == 0 {
			for _, client := range clients {
				s.AddClientStat(tx, inbound.Id, &client)
			}
		}
	} else {
		return inbound, false, err
	}
	// the core is told only about what the database holds
	if err = tx.Commit().Error; err != nil {
		return inbound, false, err
	}
	committed = true

	if inbound.Protocol == model.SingBox {
		if err = syncSing(inbound.Id, false); err != nil {
			// The admin is told it failed, so it must not stay and keep retrying.
			undo := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Where("inbound_id = ?", inbound.Id).Delete(xray.ClientTraffic{}).Error; err != nil {
					return err
				}
				return tx.Delete(model.Inbound{}, inbound.Id).Error
			})
			if undo != nil {
				return inbound, false, errors.Join(err, undo)
			}
			_ = syncSing(inbound.Id, false)
		}
		return inbound, false, err
	}
	if inbound.Protocol == model.TrustTunnel || inbound.Protocol == model.Mieru {
		return inbound, false, nil
	}
	// A listener must never become reachable before its VPN rule is loaded.
	if inbound.Protocol == model.AmneziaWG || inbound.Enable && inbound.VPNProfile != "" {
		return inbound, true, nil
	}
	needRestart := false
	if inbound.Enable {
		s.xrayApi.Init(currentCore().GetAPIPort())
		// the runtime form leaves disabled clients out
		runtimeInbound, err1 := s.buildRuntimeInboundForAPI(db, inbound)
		if err1 != nil {
			runtimeInbound = &model.Inbound{Enable: true}
			logger.Debug("Unable to prepare inbound config:", err1)
		}
		inboundJson, err1 := json.MarshalIndent(runtimeInbound.GenXrayInboundConfig(), "", "  ")
		if err1 != nil {
			logger.Debug("Unable to marshal inbound config:", err1)
		}

		err1 = s.xrayApi.AddInbound(inboundJson)
		if err1 == nil {
			logger.Debug("New inbound added by api:", inbound.Tag)
		} else {
			logger.Debug("Unable to add inbound by api:", err1)
			needRestart = true
		}
		s.xrayApi.Close()
	}

	return inbound, needRestart, err
}

// DelInbound deletes an inbound configuration by ID.
// It removes the inbound from the database and the running Xray instance if active.
// Returns whether Xray needs restart and any error.
func (s *InboundService) DelInbound(id int) (bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	db := database.GetDB()

	existing, loadErr := s.GetInbound(id)
	if loadErr != nil {
		return false, loadErr
	}
	if err := checkSingProfileUse(existing); err != nil {
		return false, err
	}
	tag := existing.Tag
	needRestart := false
	if existing.Enable && !existing.OutsideXray() {
		s.xrayApi.Init(currentCore().GetAPIPort())
		err1 := s.xrayApi.DelInbound(tag)
		if err1 == nil {
			logger.Debug("Inbound deleted by api:", tag)
		} else {
			logger.Debug("Unable to delete inbound by api:", err1)
			needRestart = true
		}
		s.xrayApi.Close()
	} else {
		logger.Debug("No enabled inbound founded to removing by api", tag)
	}

	// Delete client traffics of inbounds
	err := db.Where("inbound_id = ?", id).Delete(xray.ClientTraffic{}).Error
	if err != nil {
		return false, err
	}
	inbound, err := s.GetInbound(id)
	if err != nil {
		return false, err
	}
	clients, err := s.GetClients(inbound)
	if err != nil {
		return false, err
	}
	// Bulk-delete client IPs for every email in this inbound. The previous
	// per-client loop fired one DELETE per row — at 7k+ clients that meant
	// thousands of synchronous SQL roundtrips and a multi-second freeze.
	// Chunked to stay under SQLite's bind-variable limit on huge inbounds.
	if len(clients) > 0 {
		emails := make([]string, 0, len(clients))
		for i := range clients {
			if clients[i].Email != "" {
				emails = append(emails, clients[i].Email)
			}
		}
		for _, batch := range chunkStrings(uniqueNonEmptyStrings(emails), sqliteMaxVars) {
			if err := db.Where("client_email IN ?", batch).
				Delete(model.InboundClientIps{}).Error; err != nil {
				return false, err
			}
		}
		if err := dropClientExtras(db, emails...); err != nil {
			return false, err
		}
	}

	if err := db.Delete(model.Inbound{}, id).Error; err != nil {
		return false, err
	}
	if inbound.Protocol == model.SingBox {
		return false, syncSing(id, false)
	}
	if inbound.Protocol == model.Mieru {
		return false, syncTrust(0)
	}
	dropRelayPort(id)
	if inbound.Protocol == model.TUIC {
		ReconcileTUIC() // closes the listener now, so the port can be used again
	}
	return needRestart || inbound.Protocol == model.AmneziaWG || inbound.Enable && inbound.VPNProfile != "", nil
}

func (s *InboundService) GetInbound(id int) (*model.Inbound, error) {
	db := database.GetDB()
	inbound := &model.Inbound{}
	err := db.Model(model.Inbound{}).First(inbound, id).Error
	if err != nil {
		return nil, err
	}
	inbound.Revision = inboundRevision(*inbound)
	return inbound, nil
}

// SetInboundEnable toggles only the enable flag of an inbound, without
// rewriting the (potentially multi-MB) settings JSON. Used by the UI's
// per-row enable switch — for inbounds with thousands of clients the full
// UpdateInbound path is an order of magnitude too slow for an interactive
// toggle (parses + reserialises every client, runs O(N) traffic diff).
//
// Returns (needRestart, error). needRestart is true when the xray runtime
// could not be re-synced from the cached config and a full restart is
// required to pick up the change.
func (s *InboundService) SetInboundEnable(id int, enable bool) (bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	inbound, err := s.GetInbound(id)
	if err != nil {
		return false, err
	}
	if inbound.Enable == enable {
		return false, nil
	}
	if enable {
		candidate := *inbound
		candidate.Enable = true
		if candidate.Protocol == model.SingBox {
			if err := checkSingServer(inbound, &candidate); err != nil {
				return false, err
			}
		}
		if err := checkNewSocket(&candidate, nil); err != nil {
			return false, err
		}
	}

	db := database.GetDB()
	if err := db.Model(model.Inbound{}).Where("id = ?", id).
		Update("enable", enable).Error; err != nil {
		return false, err
	}
	inbound.Enable = enable
	if inbound.Protocol == model.SingBox {
		return false, syncSing(id, false)
	}
	if inbound.Protocol == model.TrustTunnel || inbound.Protocol == model.Mieru {
		ReconcileTrust() // or switching it back on finds its own port taken
		return false, nil
	}
	if inbound.Protocol == model.AmneziaWG {
		return true, nil
	}

	// Sync xray runtime: drop the live inbound, add it back if we're enabling.
	// "not found" and the core's ErrNoClue from DelInbound mean the inbound was
	// already absent from the live config — that's fine. Any other error
	// means the live config and DB diverged, so we ask the caller to
	// schedule a restart.
	needRestart := false
	s.xrayApi.Init(currentCore().GetAPIPort())
	defer s.xrayApi.Close()

	if err := s.xrayApi.DelInbound(inbound.Tag); err != nil &&
		!strings.Contains(err.Error(), "not found") && !strings.Contains(err.Error(), "not enough information") {
		logger.Debug("SetInboundEnable: DelInbound via api failed:", err)
		needRestart = true
	}
	if inbound.VPNProfile != "" {
		return true, nil
	}
	if !enable {
		if inbound.Protocol == model.TUIC {
			ReconcileTUIC() // or switching it back on finds its own port taken
		}
		return needRestart, nil
	}

	runtimeInbound, err := s.buildRuntimeInboundForAPI(db, inbound)
	if err != nil {
		logger.Debug("SetInboundEnable: build runtime config failed:", err)
		return true, nil
	}
	inboundJson, err := json.MarshalIndent(runtimeInbound.GenXrayInboundConfig(), "", "  ")
	if err != nil {
		logger.Debug("SetInboundEnable: marshal runtime config failed:", err)
		return true, nil
	}
	if err := s.xrayApi.AddInbound(inboundJson); err != nil {
		logger.Debug("SetInboundEnable: AddInbound via api failed:", err)
		needRestart = true
	}
	return needRestart, nil
}

// freeTunnelClient removes the limits of a client that carries a reverse tunnel: when
// it expires or runs out, the tunnel drops for everyone behind it.
func freeTunnelClient(client map[string]any) bool {
	if client["reverse"] == nil {
		return false
	}
	changed := false
	for _, limit := range []string{"totalGB", "expiryTime", "limitIp", "reset", "resetMax", "resetDay", "resetWeekday"} {
		if value, ok := client[limit].(float64); ok && value != 0 {
			client[limit] = 0
			changed = true
		}
	}
	return changed
}

// numericTgID turns a Telegram ID sent as text into the number the panel searches for.
func numericTgID(client map[string]any) bool {
	text, ok := client["tgId"].(string)
	if !ok {
		return false
	}
	text = strings.ReplaceAll(text, " ", "")
	id, err := strconv.ParseInt(text, 10, 64)
	if err != nil && text != "" {
		return false
	}
	client["tgId"] = id
	return true
}

// freeTunnelClients applies freeTunnelClient and numericTgID to a whole settings object.
func freeTunnelClients(settings string) string {
	var parsed map[string]any
	if json.Unmarshal([]byte(settings), &parsed) != nil {
		return settings
	}
	changed := false
	clients, _ := parsed["clients"].([]any)
	for _, entry := range clients {
		if client, ok := entry.(map[string]any); ok {
			changed = freeTunnelClient(client) || changed
			changed = numericTgID(client) || changed
		}
	}
	if !changed {
		return settings
	}
	out, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return settings
	}
	return string(out)
}

// keepReverse copies a tunnel client's reverse tag into an edit that does not mention it.
// Without the tag its UUID becomes a normal login; only an explicit "reverse": null removes it.
func keepReverse(old, updated map[string]any) bool {
	reverse := old["reverse"]
	if _, mentioned := updated["reverse"]; mentioned || reverse == nil {
		return false
	}
	updated["reverse"] = reverse
	return true
}

// keepReverseTags applies keepReverse to a whole inbound edit, matching clients by id.
func keepReverseTags(oldSettings, newSettings string) string {
	var old, updated map[string]any
	if json.Unmarshal([]byte(oldSettings), &old) != nil || json.Unmarshal([]byte(newSettings), &updated) != nil {
		return newSettings
	}
	byID := map[any]map[string]any{}
	oldClients, _ := old["clients"].([]any)
	for _, entry := range oldClients {
		if client, ok := entry.(map[string]any); ok && client["id"] != nil {
			byID[client["id"]] = client
		}
	}
	changed := false
	newClients, _ := updated["clients"].([]any)
	for _, entry := range newClients {
		if client, ok := entry.(map[string]any); ok && client["id"] != nil {
			changed = keepReverse(byID[client["id"]], client) || changed
		}
	}
	if !changed {
		return newSettings
	}
	out, err := json.MarshalIndent(updated, "", "  ")
	if err != nil {
		return newSettings
	}
	return string(out)
}

// UpdateInbound modifies an existing inbound configuration.
// It validates changes, updates the database, and syncs with the running Xray instance.
// Returns the updated inbound, whether Xray needs restart, and any error.
// checkCredentialsKept refuses an edit that leaves a client without the value it
// authenticates with. Clients already saved that way stay editable.
func (s *InboundService) checkCredentialsKept(oldInbound, newInbound *model.Inbound) error {
	credential := func(protocol model.Protocol, c model.Client) string {
		switch protocol {
		case "trojan":
			return c.Password
		case "shadowsocks":
			return c.Email
		case "hysteria", "hysteria2":
			return c.Auth
		case "vmess", "vless":
			return c.ID
		}
		return "-"
	}
	newClients, err := s.GetClients(newInbound)
	if err != nil {
		return err
	}
	oldClients, err := s.GetClients(oldInbound)
	if err != nil {
		return err
	}
	alreadyEmpty := map[string]bool{}
	for _, c := range oldClients {
		if credential(oldInbound.Protocol, c) == "" {
			alreadyEmpty[c.Email] = true
		}
	}
	for _, c := range newClients {
		if credential(newInbound.Protocol, c) == "" && !alreadyEmpty[c.Email] {
			return common.NewError("empty client ID")
		}
	}
	return nil
}

func (s *InboundService) UpdateInbound(inbound *model.Inbound) (*model.Inbound, bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := checkRealityFinalMask(inbound.StreamSettings); err != nil {
		return inbound, false, err
	}
	if err := checkPortZero(inbound.Listen, inbound.Port); err != nil {
		return inbound, false, err
	}
	exist, err := s.checkPortExist(inboundBind(inbound), inbound.Port, inbound.Id, inboundTransports(inbound))
	if err != nil {
		return inbound, false, err
	}
	if exist {
		return inbound, false, portTakenError(inboundBind(inbound), inbound.Port, inbound.Id, inboundTransports(inbound))
	}

	oldInbound, err := s.GetInbound(inbound.Id)
	if err != nil {
		return inbound, false, err
	}

	if err := checkNewSocket(inbound, []*model.Inbound{oldInbound}); err != nil {
		return inbound, false, err
	}
	if inbound.Revision != "" && inbound.Revision != oldInbound.Revision {
		return inbound, false, common.NewError("This inbound changed while the form was open. Reload it before saving.")
	}
	if err := prepareInboundVPN(oldInbound, inbound); err != nil {
		return inbound, false, err
	}
	previousSing := *oldInbound
	tag := oldInbound.Tag
	if oldInbound.StreamSettings != inbound.StreamSettings || oldInbound.Port != inbound.Port || oldInbound.Protocol != inbound.Protocol {
		if _, err := transportCheck(inbound); err != nil {
			return inbound, false, err
		}
	}
	if err := checkCertificates(oldInbound.StreamSettings, inbound.StreamSettings); err != nil {
		return inbound, false, err
	}
	if err := checkObfsPassword(oldInbound.StreamSettings, inbound.StreamSettings); err != nil {
		return inbound, false, err
	}
	if inbound.Protocol == model.AmneziaWG {
		if inbound.Settings, err = prepareAWG(oldInbound.Settings, inbound.Settings); err != nil {
			return inbound, false, err
		}
		if err := checkVPNDatapath(inbound); err != nil { // a mode the request left out came from the stored one
			return inbound, false, err
		}
	} else if inbound.Protocol == model.WireGuard {
		if inbound.Settings, err = prepareWireguard(oldInbound.Settings, inbound.Settings); err != nil {
			return inbound, false, err
		}
	}
	if err := checkOpenProxy(oldInbound, inbound); err != nil {
		return inbound, false, err
	}
	if clients, err := s.GetClients(inbound); err == nil {
		known, _ := s.GetClients(oldInbound)
		if err := s.checkDestinations(clients, known); err != nil {
			return inbound, false, err
		}
	}
	if err := checkInboundSettings(inbound.Protocol, oldInbound.Settings, inbound.Settings); err != nil {
		return inbound, false, err
	}
	candidate := *inbound
	candidate.Tag = oldInbound.Tag
	if err := checkInboundLoads(oldInbound, &candidate); err != nil {
		return inbound, false, err
	}

	db := database.GetDB()
	tx := db.Begin()

	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
		}
	}()

	inbound.Settings = freeTunnelClients(keepReverseTags(oldInbound.Settings, inbound.Settings))
	if err = s.checkCredentialsKept(oldInbound, inbound); err != nil {
		return inbound, false, err
	}

	err = s.updateClientTraffics(tx, oldInbound, inbound)
	if err != nil {
		return inbound, false, err
	}

	// Ensure created_at and updated_at exist in inbound.Settings clients
	{
		var oldSettings map[string]any
		_ = json.Unmarshal([]byte(oldInbound.Settings), &oldSettings)
		emailToCreated := map[string]int64{}
		emailToUpdated := map[string]int64{}
		if oldSettings != nil {
			if oc, ok := oldSettings["clients"].([]any); ok {
				for _, it := range oc {
					if m, ok2 := it.(map[string]any); ok2 {
						if email, ok3 := m["email"].(string); ok3 {
							switch v := m["created_at"].(type) {
							case float64:
								emailToCreated[email] = int64(v)
							case int64:
								emailToCreated[email] = v
							}
							switch v := m["updated_at"].(type) {
							case float64:
								emailToUpdated[email] = int64(v)
							case int64:
								emailToUpdated[email] = v
							}
						}
					}
				}
			}
		}
		var newSettings map[string]any
		if err2 := json.Unmarshal([]byte(inbound.Settings), &newSettings); err2 == nil && newSettings != nil {
			now := time.Now().Unix() * 1000
			if nSlice, ok := newSettings["clients"].([]any); ok {
				for i := range nSlice {
					if m, ok2 := nSlice[i].(map[string]any); ok2 {
						email, _ := m["email"].(string)
						if _, ok3 := m["created_at"]; !ok3 {
							if v, ok4 := emailToCreated[email]; ok4 && v > 0 {
								m["created_at"] = v
							} else {
								m["created_at"] = now
							}
						}
						// Preserve client's updated_at if present; do not bump on parent inbound update
						if _, hasUpdated := m["updated_at"]; !hasUpdated {
							if v, ok4 := emailToUpdated[email]; ok4 && v > 0 {
								m["updated_at"] = v
							}
						}
						nSlice[i] = m
					}
				}
				newSettings["clients"] = nSlice
				if bs, err3 := json.MarshalIndent(newSettings, "", "  "); err3 == nil {
					inbound.Settings = string(bs)
				}
			}
		}
	}

	// Up and Down stay: a form opened a while ago would wind the usage counters back
	oldInbound.Total = inbound.Total
	oldInbound.Remark = inbound.Remark
	oldInbound.Enable = inbound.Enable
	oldInbound.ExpiryTime = inbound.ExpiryTime
	oldInbound.TrafficReset = inbound.TrafficReset
	oldInbound.TrafficResetDay = inbound.TrafficResetDay
	oldInbound.KeepClientUsage = inbound.KeepClientUsage
	oldInbound.ExcludeFromSub = inbound.ExcludeFromSub
	oldInbound.SubSortIndex = inbound.SubSortIndex
	oldInbound.VPNProfile = inbound.VPNProfile
	oldInbound.Listen = inbound.Listen
	oldInbound.Port = inbound.Port
	oldInbound.Protocol = inbound.Protocol
	oldInbound.Settings = inbound.Settings
	oldInbound.StreamSettings = inbound.StreamSettings
	oldInbound.Sniffing = inbound.Sniffing
	wantedTag := fmt.Sprintf("inbound-%v", inbound.Port)
	if inbound.Listen != "" && inbound.Listen != "0.0.0.0" && inbound.Listen != "::" && inbound.Listen != "::0" {
		wantedTag = fmt.Sprintf("inbound-%v:%v", inbound.Listen, inbound.Port)
	}
	// an inbound sharing its port keeps the suffixed tag it was given: routing rules name it
	if oldInbound.Protocol != model.SingBox && oldInbound.Tag != wantedTag && !strings.HasPrefix(oldInbound.Tag, wantedTag+"-") {
		if oldInbound.Tag, err = s.freeTag(wantedTag, oldInbound.Id); err != nil {
			return inbound, false, err
		}
	}

	// the core is told only about what the database holds
	if err = tx.Save(oldInbound).Error; err != nil {
		return inbound, false, err
	}
	if err = tx.Commit().Error; err != nil {
		return inbound, false, err
	}
	committed = true
	inbound.Revision = inboundRevision(*oldInbound)

	if inbound.Protocol == model.SingBox {
		e := syncSing(inbound.Id, false)
		if e != nil && previousSing.Enable && inbound.Enable && previousSing.VPNProfile == inbound.VPNProfile && (previousSing.Settings != oldInbound.Settings || previousSing.Listen != oldInbound.Listen || previousSing.Port != oldInbound.Port) {
			// Restore transport/version only when the submitted account and access limits did not change.
			a, _, _, ea := parseSingSettings(previousSing.Settings)
			b, _, _, eb := parseSingSettings(oldInbound.Settings)
			if ea == nil && eb == nil && reflect.DeepEqual(a.Clients, b.Clients) && previousSing.Total == oldInbound.Total && previousSing.ExpiryTime == oldInbound.ExpiryTime {
				restored := database.GetDB().Model(&model.Inbound{}).Where("id=? AND settings=?", oldInbound.Id, oldInbound.Settings).Updates(map[string]any{"settings": previousSing.Settings, "listen": previousSing.Listen, "port": previousSing.Port, "tag": previousSing.Tag})
				if restored.Error == nil && restored.RowsAffected == 1 && syncSing(inbound.Id, true) == nil {
					return inbound, false, common.NewError("sing-box startup failed, previous configuration restored")
				}
			}
		}
		return inbound, false, e
	}
	if inbound.Protocol == model.TrustTunnel || inbound.Protocol == model.Mieru {
		return inbound, false, nil
	}
	if inbound.Protocol == model.AmneziaWG {
		if previousSing.VPNProfile != inbound.VPNProfile { // nothing may leave by the old route until the restart
			s.xrayApi.Init(currentCore().GetAPIPort())
			_ = s.xrayApi.DelInbound(tag)
			s.xrayApi.Close()
		}
		return inbound, true, nil
	}
	needRestart := false
	s.xrayApi.Init(currentCore().GetAPIPort())
	if s.xrayApi.DelInbound(tag) == nil {
		logger.Debug("Old inbound deleted by api:", tag)
	}
	if previousSing.VPNProfile != "" || inbound.VPNProfile != "" {
		s.xrayApi.Close()
		return inbound, true, nil
	}
	if inbound.Enable {
		runtimeInbound, err2 := s.buildRuntimeInboundForAPI(db, oldInbound)
		if err2 != nil {
			logger.Debug("Unable to prepare runtime inbound config:", err2)
			needRestart = true
		} else {
			inboundJson, err2 := json.MarshalIndent(runtimeInbound.GenXrayInboundConfig(), "", "  ")
			if err2 != nil {
				logger.Debug("Unable to marshal updated inbound config:", err2)
				needRestart = true
			} else {
				err2 = s.xrayApi.AddInbound(inboundJson)
				if err2 == nil {
					logger.Debug("Updated inbound added by api:", oldInbound.Tag)
				} else {
					logger.Debug("Unable to update inbound by api:", err2)
					needRestart = true
				}
			}
		}
	}
	s.xrayApi.Close()

	return inbound, needRestart, nil
}

func (s *InboundService) buildRuntimeInboundForAPI(tx *gorm.DB, inbound *model.Inbound) (*model.Inbound, error) {
	if inbound == nil {
		return nil, fmt.Errorf("inbound is nil")
	}

	runtimeInbound := *inbound
	settings := map[string]any{}
	if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
		return nil, err
	}

	clients, ok := settings["clients"].([]any)
	if !ok {
		return &runtimeInbound, nil
	}

	var clientStats []xray.ClientTraffic
	err := tx.Model(xray.ClientTraffic{}).
		Where("inbound_id = ?", inbound.Id).
		Select("email", "enable").
		Find(&clientStats).Error
	if err != nil {
		return nil, err
	}

	enableMap := make(map[string]bool, len(clientStats))
	for _, clientTraffic := range clientStats {
		enableMap[clientTraffic.Email] = clientTraffic.Enable
	}

	finalClients := make([]any, 0, len(clients))
	for _, client := range clients {
		c, ok := client.(map[string]any)
		if !ok {
			continue
		}

		email, _ := c["email"].(string)
		if enable, exists := enableMap[email]; exists && !enable {
			continue
		}

		if manualEnable, ok := c["enable"].(bool); ok && !manualEnable {
			continue
		}

		finalClients = append(finalClients, c)
		if destination.Ready() {
			for _, variant := range destination.Variants(string(inbound.Protocol), c) {
				finalClients = append(finalClients, variant)
			}
		}
	}

	if inbound.Protocol == model.Shadowsocks {
		setShadowsocksClientMethods(settings, finalClients)
		if len(clients) > 0 && len(finalClients) == 0 {
			finalClients = lockShadowsocks2022(settings)
		}
	}

	settings["clients"] = finalClients
	if inbound.Protocol == model.WireGuard {
		withWireguardPeers(settings, finalClients)
	}
	modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return nil, err
	}
	runtimeInbound.Settings = string(modifiedSettings)
	if inbound.Protocol == model.TUIC {
		return tuicRelay(runtimeInbound)
	}
	runtimeInbound.StreamSettings = withoutRealityFinalMask(runtimeInbound.StreamSettings)

	return &runtimeInbound, nil
}

// needsLock reports a running 2022 inbound left with no client in service. Emptied through
// the API it accepts its server key, which every old link carries: only a restart, which
// puts the locked user in, closes it.
func (s *InboundService) needsLock(db *gorm.DB, inboundId int) bool {
	var inbound model.Inbound
	if db.First(&inbound, inboundId).Error != nil || !inbound.Enable || inbound.Protocol != model.Shadowsocks {
		return false
	}
	runtimeInbound, err := s.buildRuntimeInboundForAPI(db, &inbound)
	return err == nil && strings.Contains(runtimeInbound.Settings, `"`+lockedEmail+`"`)
}

// updateClientTraffics syncs the ClientTraffic rows with the inbound's clients
// list: removes rows for emails that disappeared, inserts rows for newly-added
// emails. Uses sets for O(N) lookup — the previous nested-loop implementation
// was O(N²) and degraded into multi-second pauses on inbounds with thousands
// of clients (toggling, saving, or deleting any such inbound felt frozen).
func (s *InboundService) updateClientTraffics(tx *gorm.DB, oldInbound *model.Inbound, newInbound *model.Inbound) error {
	oldClients, err := s.GetClients(oldInbound)
	if err != nil {
		return err
	}
	newClients, err := s.GetClients(newInbound)
	if err != nil {
		return err
	}

	// Email is the unique key for ClientTraffic rows. Clients without an
	// email have no stats row to sync — skip them on both sides instead of
	// risking a unique-constraint hit or accidental delete of an unrelated row.
	oldEmails := make(map[string]struct{}, len(oldClients))
	for i := range oldClients {
		if oldClients[i].Email == "" {
			continue
		}
		oldEmails[oldClients[i].Email] = struct{}{}
	}
	newEmails := make(map[string]struct{}, len(newClients))
	for i := range newClients {
		if newClients[i].Email == "" {
			continue
		}
		newEmails[newClients[i].Email] = struct{}{}
	}

	// Removed clients — drop their stats rows.
	for i := range oldClients {
		email := oldClients[i].Email
		if email == "" {
			continue
		}
		if _, kept := newEmails[email]; kept {
			continue
		}
		if err := s.DelClientStat(tx, email); err != nil {
			return err
		}
	}
	// Added clients — create their stats rows.
	for i := range newClients {
		email := newClients[i].Email
		if email == "" {
			continue
		}
		if _, existed := oldEmails[email]; existed {
			continue
		}
		if err := s.AddClientStat(tx, oldInbound.Id, &newClients[i]); err != nil {
			return err
		}
	}
	return nil
}

// checkClientName refuses characters that break subscription links and API paths.
func checkClientName(what, value string) error {
	bad := func(r rune) bool { return r == ' ' || r == '/' || r == '\\' || r < 0x20 || r == 0x7f }
	if strings.ContainsFunc(value, bad) {
		return common.NewError("Client "+what+" may not contain spaces, slashes or control characters:", value)
	}
	return nil
}

func (s *InboundService) AddInboundClient(data *model.Inbound) (bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	return s.addClientsLocked(data, nil)
}

func (s *InboundService) addClientsLocked(data *model.Inbound, usage map[string]xray.ClientTraffic) (bool, error) {
	data.Settings = freeTunnelClients(data.Settings)
	clients, err := s.GetClients(data)
	if err != nil {
		return false, err
	}
	if len(clients) == 0 {
		return false, common.NewError("no client in the request")
	}
	if err := s.checkDestinations(clients, nil); err != nil {
		return false, err
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(data.Settings), &settings)
	if err != nil {
		return false, err
	}

	interfaceClients, _ := settings["clients"].([]any)
	// Add timestamps for new clients being appended
	nowTs := time.Now().Unix() * 1000
	for i := range interfaceClients {
		if cm, ok := interfaceClients[i].(map[string]any); ok {
			if _, ok2 := cm["created_at"]; !ok2 {
				cm["created_at"] = nowTs
			}
			cm["updated_at"] = nowTs
			interfaceClients[i] = cm
		}
	}
	for _, client := range clients {
		if err := checkClientName("email", client.Email); err != nil {
			return false, err
		}
		if err := checkClientName("subscription id", client.SubID); err != nil {
			return false, err
		}
	}
	existEmail, err := s.checkEmailsExistForClients(clients)
	if err != nil {
		return false, err
	}
	if existEmail != "" {
		return false, common.NewError("Duplicate email:", existEmail)
	}

	oldInbound, err := s.GetInbound(data.Id)
	if err != nil {
		return false, err
	}

	// Secure client ID
	for _, client := range clients {
		switch oldInbound.Protocol {
		case "trojan":
			if client.Password == "" {
				return false, common.NewError("empty client ID")
			}
		case "shadowsocks":
			if client.Email == "" {
				return false, common.NewError("empty client ID")
			}
		case "hysteria", "hysteria2":
			if client.Auth == "" {
				return false, common.NewError("empty client ID")
			}
		default:
			if client.ID == "" {
				return false, common.NewError("empty client ID")
			}
		}
	}

	var oldSettings map[string]any
	err = json.Unmarshal([]byte(oldInbound.Settings), &oldSettings)
	if err != nil {
		return false, err
	}

	oldClients, _ := oldSettings["clients"].([]any)
	oldClients = append(oldClients, interfaceClients...)

	oldSettings["clients"] = oldClients
	if oldInbound.Protocol == model.WireGuard || oldInbound.Protocol == model.AmneziaWG {
		if err := fillWireguardClients(oldSettings); err != nil {
			return false, err
		}
	}

	newSettings, err := json.MarshalIndent(oldSettings, "", "  ")
	if err != nil {
		return false, err
	}

	if oldInbound.Protocol == model.SingBox || oldInbound.Protocol == model.TrustTunnel || oldInbound.Protocol == model.Mieru || oldInbound.Protocol == model.TUIC || oldInbound.Protocol == model.MASQUE {
		if err := checkInboundSettings(oldInbound.Protocol, "", string(newSettings)); err != nil {
			return false, err
		}
	}
	oldInbound.Settings = string(newSettings)
	if oldInbound.Protocol == model.AmneziaWG {
		if err := checkAWG(oldInbound.Settings); err != nil {
			return false, err
		}
	}
	if oldInbound.Protocol == model.WireGuard || oldInbound.Protocol == model.AmneziaWG { // with the generated keys and addresses
		all, err := s.GetClients(oldInbound)
		if err != nil {
			return false, err
		}
		clients = all[len(all)-len(clients):]
	}

	db := database.GetDB()
	tx := db.Begin()

	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
		}
	}()

	stats := make([]xray.ClientTraffic, 0, len(clients))
	for _, client := range clients {
		if client.Email == "" {
			continue
		}
		stat := clientStat(data.Id, &client)
		used := usage[client.Email]
		stat.Up, stat.Down, stat.AllTime, stat.LastOnline, stat.ResetCount = used.Up, used.Down, used.AllTime, used.LastOnline, used.ResetCount
		stats = append(stats, stat)
	}
	// Stay below the SQLite parameter limit even on older builds.
	if len(stats) > 0 {
		if err = tx.CreateInBatches(&stats, 32).Error; err != nil {
			return false, err
		}
	}
	// the core is told only about what the database holds
	if err = tx.Save(oldInbound).Error; err != nil {
		return false, err
	}
	if err = tx.Commit().Error; err != nil {
		return false, err
	}
	committed = true

	if oldInbound.Protocol == model.SingBox {
		return false, syncSing(oldInbound.Id, false)
	}
	if oldInbound.Protocol == model.Mieru {
		return false, syncTrust(0)
	}
	if oldInbound.Protocol == model.TrustTunnel {
		return false, nil
	}
	if oldInbound.Protocol == model.AmneziaWG {
		return true, nil
	}
	needRestart := false
	s.xrayApi.Init(currentCore().GetAPIPort())
	for _, client := range clients {
		if len(client.Email) > 0 {
			if client.Enable {
				cipher := ""
				if oldInbound.Protocol == "shadowsocks" {
					cipher, _ = oldSettings["method"].(string)
				}
				err1 := s.xrayApi.AddUser(string(oldInbound.Protocol), oldInbound.Tag, withWireguardAccount(map[string]any{
					"email":    client.Email,
					"id":       client.ID,
					"auth":     client.Auth,
					"security": client.Security,
					"flow":     client.Flow,
					"reverse":  client.Reverse,
					"password": client.Password,
					"cipher":   cipher,
					"testseed": oldSettings["testseed"],
				}, client))
				if err1 == nil {
					logger.Debug("Client added by api:", client.Email)
				} else {
					logger.Debug("Error in adding client by api:", err1)
					needRestart = true
					break
				}
			}
		} else {
			needRestart = true
		}
	}
	s.xrayApi.Close()

	return needRestart || s.needsLock(db, oldInbound.Id), nil
}

func (s *InboundService) getClientPrimaryKey(protocol model.Protocol, client model.Client) string {
	switch protocol {
	case model.Trojan:
		return client.Password
	case model.Shadowsocks:
		return client.Email
	case model.Hysteria:
		return client.Auth
	default:
		return client.ID
	}
}

func (s *InboundService) writeBackClientSubID(sourceInboundID int, sourceProtocol model.Protocol, client model.Client, subID string) (bool, error) {
	client.SubID = subID
	client.UpdatedAt = time.Now().UnixMilli()
	clientID := s.getClientPrimaryKey(sourceProtocol, client)
	if clientID == "" {
		return false, common.NewError("empty client ID")
	}

	settingsBytes, err := json.Marshal(map[string][]model.Client{
		"clients": {client},
	})
	if err != nil {
		return false, err
	}

	updatePayload := &model.Inbound{
		Id:       sourceInboundID,
		Settings: string(settingsBytes),
	}
	return s.UpdateInboundClient(updatePayload, clientID)
}

func (s *InboundService) generateRandomCredential(targetProtocol model.Protocol) string {
	switch targetProtocol {
	case model.VMESS, model.VLESS:
		return uuid.NewString()
	default:
		return strings.ReplaceAll(uuid.NewString(), "-", "")
	}
}

func (s *InboundService) buildTargetClientFromSource(source model.Client, targetProtocol model.Protocol, email string, flow string) (model.Client, error) {
	nowTs := time.Now().UnixMilli()
	target := source
	target.Email = email
	target.CreatedAt = nowTs
	target.UpdatedAt = nowTs

	target.ID = ""
	target.Password = ""
	target.Auth = ""
	target.Flow = ""
	// a copy gets its own keys and tunnel address
	target.PrivateKey, target.PublicKey, target.PreSharedKey, target.AllowedIPs = "", "", "", nil

	switch targetProtocol {
	case model.MASQUE, model.TUIC, model.TrustTunnel, model.Mieru, model.SingBox:
		target.ID = uuid.NewString()
		target.Password = s.generateRandomCredential(model.Trojan)
	case model.VMESS:
		target.ID = s.generateRandomCredential(targetProtocol)
	case model.VLESS:
		target.ID = s.generateRandomCredential(targetProtocol)
		if flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443" {
			target.Flow = flow
		}
	case model.Trojan, model.Shadowsocks:
		target.Password = s.generateRandomCredential(targetProtocol)
	case model.Hysteria:
		target.Auth = s.generateRandomCredential(targetProtocol)
	default:
		target.ID = s.generateRandomCredential(targetProtocol)
	}

	return target, nil
}

func (s *InboundService) nextAvailableCopiedEmail(originalEmail string, targetID int, occupied map[string]struct{}) string {
	base := fmt.Sprintf("%s_%d", originalEmail, targetID)
	candidate := base
	suffix := 0
	for {
		if _, exists := occupied[strings.ToLower(candidate)]; !exists {
			occupied[strings.ToLower(candidate)] = struct{}{}
			return candidate
		}
		suffix++
		candidate = fmt.Sprintf("%s_%d", base, suffix)
	}
}

func (s *InboundService) CopyInboundClients(targetInboundID int, sourceInboundID int, clientEmails []string, flow string) (*CopyClientsResult, bool, error) {
	result := &CopyClientsResult{
		Added:   []string{},
		Skipped: []string{},
		Errors:  []string{},
	}
	if targetInboundID == sourceInboundID {
		return result, false, common.NewError("source and target inbounds must be different")
	}

	targetInbound, err := s.GetInbound(targetInboundID)
	if err != nil {
		return result, false, err
	}
	sourceInbound, err := s.GetInbound(sourceInboundID)
	if err != nil {
		return result, false, err
	}

	sourceClients, err := s.GetClients(sourceInbound)
	if err != nil {
		return result, false, err
	}
	if len(sourceClients) == 0 {
		return result, false, nil
	}

	allowedEmails := map[string]struct{}{}
	if len(clientEmails) > 0 {
		for _, email := range clientEmails {
			allowedEmails[strings.ToLower(strings.TrimSpace(email))] = struct{}{}
		}
	}

	occupiedEmails := map[string]struct{}{}
	allEmails, err := s.getAllEmails()
	if err != nil {
		return result, false, err
	}
	for _, email := range allEmails {
		clean := strings.Trim(email, "\"")
		if clean != "" {
			occupiedEmails[strings.ToLower(clean)] = struct{}{}
		}
	}

	newClients := make([]model.Client, 0)
	needRestart := false
	for _, sourceClient := range sourceClients {
		originalEmail := strings.TrimSpace(sourceClient.Email)
		if originalEmail == "" {
			continue
		}
		if len(allowedEmails) > 0 {
			if _, ok := allowedEmails[strings.ToLower(originalEmail)]; !ok {
				continue
			}
		}

		if sourceClient.SubID == "" {
			newSubID := uuid.NewString()
			subNeedRestart, subErr := s.writeBackClientSubID(sourceInbound.Id, sourceInbound.Protocol, sourceClient, newSubID)
			if subErr != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("%s: failed to write source subId: %v", originalEmail, subErr))
				continue
			}
			if subNeedRestart {
				needRestart = true
			}
			sourceClient.SubID = newSubID
		}

		targetEmail := s.nextAvailableCopiedEmail(originalEmail, targetInboundID, occupiedEmails)
		targetClient, buildErr := s.buildTargetClientFromSource(sourceClient, targetInbound.Protocol, targetEmail, flow)
		if buildErr != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", originalEmail, buildErr))
			continue
		}
		if targetInbound.Protocol == model.MTProto {
			targetClient.ID = mtprotoSecretFor(targetInbound.Settings)
		}
		newClients = append(newClients, targetClient)
		// an old name the add would refuse must not sink the whole batch
		if nameErr := checkClientName("email", targetClient.Email); nameErr != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", originalEmail, nameErr))
			continue
		}
		if nameErr := checkClientName("subscription id", targetClient.SubID); nameErr != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", originalEmail, nameErr))
			continue
		}
		result.Added = append(result.Added, targetEmail)
	}

	if len(newClients) == 0 {
		return result, needRestart, nil
	}

	settingsPayload, err := json.Marshal(map[string][]model.Client{
		"clients": newClients,
	})
	if err != nil {
		return result, needRestart, err
	}

	addNeedRestart, err := s.AddInboundClient(&model.Inbound{
		Id:       targetInboundID,
		Settings: string(settingsPayload),
	})
	if err != nil {
		return result, needRestart, err
	}
	if addNeedRestart {
		needRestart = true
	}

	return result, needRestart, nil
}

func (s *InboundService) DelInboundClient(inboundId int, clientId string) (bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return false, err
	}
	oldInbound, err := s.GetInbound(inboundId)
	if err != nil {
		logger.Error("Load Old Data Error")
		return false, err
	}
	var settings map[string]any
	err = json.Unmarshal([]byte(oldInbound.Settings), &settings)
	if err != nil {
		return false, err
	}

	email := ""
	client_key := "id"
	switch oldInbound.Protocol {
	case "trojan":
		client_key = "password"
	case "shadowsocks":
		client_key = "email"
	case "hysteria", "hysteria2":
		client_key = "auth"
	}

	interfaceClients, _ := settings["clients"].([]any)
	var newClients []any
	needApiDel := false
	clientFound := false
	for _, client := range interfaceClients {
		c := client.(map[string]any)
		c_id := c[client_key].(string)
		if c_id == clientId {
			clientFound = true
			email, _ = c["email"].(string)
			needApiDel, _ = c["enable"].(bool)
		} else {
			newClients = append(newClients, client)
		}
	}

	if !clientFound {
		return false, common.NewError("Client Not Found In Inbound For ID:", clientId)
	}

	if len(newClients) == 0 {
		// a WireGuard inbound may be left with its peers only
		if oldInbound.Protocol == model.SingBox {
			oldInbound.Enable = false
		} else if oldInbound.Protocol != model.WireGuard {
			return false, common.NewError("no client remained in Inbound")
		}
		newClients = []any{}
	}

	settings["clients"] = newClients
	newSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}

	oldInbound.Settings = string(newSettings)

	db := database.GetDB()

	err = s.DelClientIPs(db, email)
	if err != nil {
		logger.Error("Error in delete client IPs")
		return false, err
	}
	needRestart := oldInbound.Protocol == model.AmneziaWG

	if len(email) > 0 {
		notDepleted := true
		err = db.Model(xray.ClientTraffic{}).Select("enable").Where("email = ?", email).First(&notDepleted).Error
		if err != nil {
			logger.Error("Get stats error")
			return false, err
		}
		err = s.DelClientStat(db, email)
		if err != nil {
			logger.Error("Delete stats Data Error")
			return false, err
		}
		if needApiDel && notDepleted && oldInbound.Protocol != model.TrustTunnel && oldInbound.Protocol != model.Mieru && oldInbound.Protocol != model.SingBox {
			s.xrayApi.Init(currentCore().GetAPIPort())
			err1 := s.xrayApi.RemoveUser(oldInbound.Tag, email)
			if err1 == nil {
				logger.Debug("Client deleted by api:", email)
				needRestart = false
			} else {
				if strings.Contains(err1.Error(), fmt.Sprintf("User %s not found.", email)) {
					logger.Debug("User is already deleted. Nothing to do more...")
				} else {
					logger.Debug("Error in deleting client by api:", err1)
					needRestart = true
				}
			}
			s.xrayApi.Close()
		}
	}
	if err := db.Save(oldInbound).Error; err != nil {
		return needRestart, err
	}
	if oldInbound.Protocol == model.SingBox {
		return false, syncSing(oldInbound.Id, false)
	}
	if oldInbound.Protocol == model.Mieru {
		return false, syncTrust(0)
	}
	return needRestart || s.needsLock(db, oldInbound.Id), nil
}

// mergeStoredClient fills the keys update does not have (or blanks a credential
// with) from the stored client, and returns the result.
func mergeStoredClient(settings string, index int, update map[string]any) (model.Client, error) {
	var client model.Client
	var stored struct {
		Clients []map[string]any `json:"clients"`
	}
	decoder := json.NewDecoder(strings.NewReader(settings))
	decoder.UseNumber()
	if err := decoder.Decode(&stored); err != nil {
		return client, err
	}
	if index >= len(stored.Clients) {
		return client, common.NewError("client not found")
	}
	for key, value := range stored.Clients[index] {
		sent, ok := update[key]
		if !ok || (sent == "" && (key == "id" || key == "password" || key == "auth" || key == "email")) {
			update[key] = value
		}
	}
	data, err := json.Marshal(update)
	if err != nil {
		return client, err
	}
	err = json.Unmarshal(data, &client)
	return client, err
}

func (s *InboundService) UpdateInboundClient(data *model.Inbound, clientId string) (bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return false, err
	}
	// TODO: check if TrafficReset field is updating
	clients, err := s.GetClients(data)
	if err != nil {
		return false, err
	}
	if len(clients) == 0 {
		return false, common.NewError("no client in the request")
	}
	if err := s.checkDestinations(clients, nil); err != nil {
		return false, err
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(data.Settings), &settings)
	if err != nil {
		return false, err
	}

	interfaceClients, _ := settings["clients"].([]any)

	oldInbound, err := s.GetInbound(data.Id)
	if err != nil {
		return false, err
	}

	oldClients, err := s.GetClients(oldInbound)
	if err != nil {
		return false, err
	}

	oldEmail := ""
	newClientId := ""
	clientIndex := -1
	for index, oldClient := range oldClients {
		oldClientId := ""
		switch oldInbound.Protocol {
		case "trojan":
			oldClientId = oldClient.Password
			newClientId = clients[0].Password
		case "shadowsocks":
			oldClientId = oldClient.Email
			newClientId = clients[0].Email
		case "hysteria", "hysteria2":
			oldClientId = oldClient.Auth
			newClientId = clients[0].Auth
		default:
			oldClientId = oldClient.ID
			newClientId = clients[0].ID
		}
		if clientId == oldClientId {
			oldEmail = oldClient.Email
			clientIndex = index
			break
		}
	}

	// an API update that leaves the credential out is partial: everything it does not send stays
	if clientIndex >= 0 && len(interfaceClients) > 0 {
		old := oldClients[clientIndex]
		partial := false
		switch oldInbound.Protocol {
		case "trojan":
			partial = clients[0].Password == "" && old.Password != ""
		case "shadowsocks":
			partial = (clients[0].Password == "" && old.Password != "") || (clients[0].Email == "" && old.Email != "")
		case "hysteria", "hysteria2":
			partial = clients[0].Auth == "" && old.Auth != ""
		case "vmess", "vless":
			partial = clients[0].ID == "" && old.ID != ""
		}
		if updated, ok := interfaceClients[0].(map[string]any); ok && partial {
			merged, err := mergeStoredClient(oldInbound.Settings, clientIndex, updated)
			if err != nil {
				return false, err
			}
			clients[0] = merged
			switch oldInbound.Protocol {
			case "trojan":
				newClientId = merged.Password
			case "shadowsocks":
				newClientId = merged.Email
			case "hysteria", "hysteria2":
				newClientId = merged.Auth
			default:
				newClientId = merged.ID
			}
		}
	}

	// Validate new client ID
	if newClientId == "" || clientIndex == -1 {
		return false, common.NewError("empty client ID")
	}

	// only changed values are checked, so clients saved before this rule stay editable
	if clients[0].Email != oldEmail {
		if err := checkClientName("email", clients[0].Email); err != nil {
			return false, err
		}
	}
	if clients[0].SubID != oldClients[clientIndex].SubID {
		if err := checkClientName("subscription id", clients[0].SubID); err != nil {
			return false, err
		}
	}

	// a change of letter case alone is not a clash with itself
	if len(clients[0].Email) > 0 && !strings.EqualFold(clients[0].Email, oldEmail) {
		existEmail, err := s.checkEmailsExistForClients(clients)
		if err != nil {
			return false, err
		}
		if existEmail != "" {
			return false, common.NewError("Duplicate email:", existEmail)
		}
	}

	var oldSettings map[string]any
	err = json.Unmarshal([]byte(oldInbound.Settings), &oldSettings)
	if err != nil {
		return false, err
	}
	settingsClients, _ := oldSettings["clients"].([]any)
	if len(interfaceClients) > 0 {
		oldMap, _ := settingsClients[clientIndex].(map[string]any)
		if newMap, ok := interfaceClients[0].(map[string]any); ok && keepReverse(oldMap, newMap) {
			clients[0].Reverse = oldClients[clientIndex].Reverse
		}
		if newMap, ok := interfaceClients[0].(map[string]any); ok && freeTunnelClient(newMap) {
			clients[0].TotalGB, clients[0].ExpiryTime, clients[0].LimitIP, clients[0].Reset = 0, 0, 0, 0
			clients[0].ResetMax, clients[0].ResetDay, clients[0].ResetWeekday = 0, 0, 0
		}
		if newMap, ok := interfaceClients[0].(map[string]any); ok {
			numericTgID(newMap)
		}
	}
	// Preserve created_at and set updated_at for the replacing client
	var preservedCreated any
	if clientIndex >= 0 && clientIndex < len(settingsClients) {
		if oldMap, ok := settingsClients[clientIndex].(map[string]any); ok {
			if v, ok2 := oldMap["created_at"]; ok2 {
				preservedCreated = v
			}
		}
	}
	if len(interfaceClients) > 0 {
		if newMap, ok := interfaceClients[0].(map[string]any); ok {
			if preservedCreated == nil {
				preservedCreated = time.Now().Unix() * 1000
			}
			newMap["created_at"] = preservedCreated
			newMap["updated_at"] = time.Now().Unix() * 1000
			interfaceClients[0] = newMap
		}
	}
	if oldInbound.Protocol == model.WireGuard || oldInbound.Protocol == model.AmneziaWG {
		oldMap, _ := settingsClients[clientIndex].(map[string]any)
		if newMap, ok := interfaceClients[0].(map[string]any); ok {
			keepWireguardKeys(oldMap, newMap)
		}
	}
	settingsClients[clientIndex] = interfaceClients[0]
	oldSettings["clients"] = settingsClients
	if oldInbound.Protocol == model.WireGuard || oldInbound.Protocol == model.AmneziaWG {
		if err := fillWireguardClients(oldSettings); err != nil {
			return false, err
		}
		filled, err := json.Marshal(interfaceClients[0])
		if err != nil {
			return false, err
		}
		clients[0] = model.Client{}
		if err := json.Unmarshal(filled, &clients[0]); err != nil {
			return false, err
		}
	}

	newSettings, err := json.MarshalIndent(oldSettings, "", "  ")
	if err != nil {
		return false, err
	}

	if oldInbound.Protocol == model.SingBox || oldInbound.Protocol == model.TrustTunnel || oldInbound.Protocol == model.Mieru || oldInbound.Protocol == model.TUIC || oldInbound.Protocol == model.MASQUE {
		if err := checkInboundSettings(oldInbound.Protocol, "", string(newSettings)); err != nil {
			return false, err
		}
	}
	oldInbound.Settings = string(newSettings)
	if oldInbound.Protocol == model.AmneziaWG {
		if err := checkAWG(oldInbound.Settings); err != nil {
			return false, err
		}
	}
	db := database.GetDB()
	tx := db.Begin()

	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
		}
	}()

	if len(clients[0].Email) > 0 {
		if len(oldEmail) > 0 {
			err = s.UpdateClientStat(tx, oldEmail, &clients[0])
			if err != nil {
				return false, err
			}
			err = s.UpdateClientIPs(tx, oldEmail, clients[0].Email)
			if err != nil {
				return false, err
			}
		} else {
			s.AddClientStat(tx, data.Id, &clients[0])
		}
	} else {
		err = s.DelClientStat(tx, oldEmail)
		if err != nil {
			return false, err
		}
		err = s.DelClientIPs(tx, oldEmail)
		if err != nil {
			return false, err
		}
	}
	// the core is told only about what the database holds
	if err = tx.Save(oldInbound).Error; err != nil {
		return false, err
	}
	if clients[0].Email != "" {
		recordChanges(tx, clientChanges(oldClients[clientIndex], clients[0]))
	}
	if err = tx.Commit().Error; err != nil {
		return false, err
	}
	committed = true

	if oldInbound.Protocol == model.SingBox {
		return false, syncSing(oldInbound.Id, false)
	}
	if oldInbound.Protocol == model.Mieru {
		return false, syncTrust(0)
	}
	if oldInbound.Protocol == model.TrustTunnel {
		return false, nil
	}
	if oldInbound.Protocol == model.AmneziaWG {
		return true, nil
	}
	needRestart := false
	if len(oldEmail) > 0 {
		s.xrayApi.Init(currentCore().GetAPIPort())
		if oldClients[clientIndex].Enable {
			err1 := s.xrayApi.RemoveUser(oldInbound.Tag, oldEmail)
			if err1 == nil {
				logger.Debug("Old client deleted by api:", oldEmail)
			} else {
				if strings.Contains(err1.Error(), fmt.Sprintf("User %s not found.", oldEmail)) {
					logger.Debug("User is already deleted. Nothing to do more...")
				} else {
					logger.Debug("Error in deleting client by api:", err1)
					needRestart = true
				}
			}
		}
		if clients[0].Enable {
			cipher := ""
			if oldInbound.Protocol == "shadowsocks" {
				cipher, _ = oldSettings["method"].(string)
			}
			err1 := s.xrayApi.AddUser(string(oldInbound.Protocol), oldInbound.Tag, withWireguardAccount(map[string]any{
				"email":    clients[0].Email,
				"id":       clients[0].ID,
				"security": clients[0].Security,
				"flow":     clients[0].Flow,
				"reverse":  clients[0].Reverse,
				"auth":     clients[0].Auth,
				"password": clients[0].Password,
				"cipher":   cipher,
				"testseed": oldSettings["testseed"],
			}, clients[0]))
			if err1 == nil {
				logger.Debug("Client edited by api:", clients[0].Email)
			} else {
				logger.Debug("Error in adding client by api:", err1)
				needRestart = true
			}
		}
		s.xrayApi.Close()
	} else {
		logger.Debug("Client old email not found")
		needRestart = true
	}
	return needRestart || s.needsLock(db, oldInbound.Id), nil
}

func (s *InboundService) AddTraffic(inboundTraffics []*xray.Traffic, clientTraffics []*xray.ClientTraffic) (bool, ClientDisables, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	return s.addTraffic(inboundTraffics, clientTraffics)
}

// settlePending stores a sample kept after a failed write before a reset closes the period it
// belongs to, or a client changes the e-mail it is stored under. The caller holds inboundWrites.
func (s *InboundService) settlePending() error {
	if len(pendingTraffic.inbounds)+len(pendingTraffic.clients) == 0 {
		return nil
	}
	if restart, _, _ := s.addTraffic(nil, nil); restart {
		isNeedXrayRestart.Store(true)
	}
	if len(pendingTraffic.inbounds)+len(pendingTraffic.clients) > 0 {
		return errors.New("earlier traffic could not be saved yet; nothing was changed, try again")
	}
	return nil
}

func (s *InboundService) addTraffic(inboundTraffics []*xray.Traffic, clientTraffics []*xray.ClientTraffic) (needRestart bool, disabled ClientDisables, err error) {
	// the core's counters are reset when read, so the sample is kept until it is committed
	inboundTraffics, clientTraffics = pendingTraffic.merge(inboundTraffics, clientTraffics)
	pendingTraffic = trafficSample{inboundTraffics, clientTraffics}
	// read before the transaction: a second connection would wait for this one to finish
	location, err := (&SettingService{}).GetTimeLocation()
	if err != nil {
		logger.Warning("traffic not saved, trying again with the next sample:", err)
		return false, ClientDisables{}, err
	}
	var failed error
	err = database.GetDB().Transaction(func(tx *gorm.DB) error {
		if err := s.addInboundTraffic(tx, inboundTraffics); err != nil {
			return err
		}
		if err := (&OutboundService{}).addOutboundTraffic(tx, inboundTraffics); err != nil {
			return err
		}
		if err := s.addClientTraffic(tx, clientTraffics); err != nil {
			return err
		}
		// Each step in its own savepoint: one that fails leaves nothing half written, the
		// sample and the other steps are still committed, and it runs again on the next tick.
		step := func(run func(*gorm.DB) (bool, error)) error {
			return tx.Transaction(func(sp *gorm.DB) (err error) {
				defer func() {
					if r := recover(); r != nil { // or no sample would be stored again
						err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
					}
				}()
				restart, err := run(sp)
				needRestart = needRestart || restart
				return err
			})
		}
		failed = errors.Join(
			step(func(sp *gorm.DB) (bool, error) {
				restart, _, err := s.autoRenewClients(sp, location)
				return restart, err
			}),
			step(func(sp *gorm.DB) (bool, error) {
				restart, found, err := s.disableInvalidClients(sp)
				if err == nil {
					disabled = found
				}
				return restart, err
			}),
			step(func(sp *gorm.DB) (bool, error) {
				restart, _, err := s.disableInvalidInbounds(sp)
				return restart, err
			}),
		)
		return nil
	})
	if err != nil {
		logger.Warning("traffic not saved, trying again with the next sample:", err)
		return needRestart, ClientDisables{}, err
	}
	pendingTraffic = trafficSample{}
	if failed != nil {
		logger.Warning("traffic saved, but renewing or disabling failed and is tried again:", failed)
	}
	return needRestart, disabled, failed
}

func (s *InboundService) addInboundTraffic(tx *gorm.DB, traffics []*xray.Traffic) error {
	if len(traffics) == 0 {
		return nil
	}

	var err error

	for _, traffic := range traffics {
		if traffic.IsInbound {
			recordProtocolHour(tx, traffic, time.Now().Unix()/3600)
			err = tx.Model(&model.Inbound{}).Where("tag = ?", traffic.Tag).
				Updates(map[string]any{
					"up":       gorm.Expr("up + ?", traffic.Up),
					"down":     gorm.Expr("down + ?", traffic.Down),
					"all_time": gorm.Expr("COALESCE(all_time, 0) + ?", traffic.Up+traffic.Down),
				}).Error
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *InboundService) addClientTraffic(tx *gorm.DB, traffics []*xray.ClientTraffic) (err error) {
	if len(traffics) == 0 {
		// Empty onlineUsers
		if p := currentCore(); p != nil {
			p.SetOnlineClients(make([]string, 0))
		}
		return nil
	}

	onlineClients := make([]string, 0)

	emails := make([]string, 0, len(traffics))
	for _, traffic := range traffics {
		emails = append(emails, traffic.Email)
	}
	dbClientTraffics := make([]*xray.ClientTraffic, 0, len(traffics))
	for _, batch := range chunkStrings(uniqueNonEmptyStrings(emails), sqliteMaxVars) {
		var page []*xray.ClientTraffic
		if err = tx.Model(xray.ClientTraffic{}).Where("email IN ?", batch).Find(&page).Error; err != nil {
			return err
		}
		dbClientTraffics = append(dbClientTraffics, page...)
	}

	// Avoid empty slice error
	if len(dbClientTraffics) == 0 {
		return nil
	}

	// Index by email for O(N) merge — the previous nested loop was O(N²)
	// and dominated each cron tick on inbounds with thousands of active
	// clients (7500 × 7500 = 56M string comparisons every 10 seconds).
	trafficByEmail := make(map[string]*xray.ClientTraffic, len(traffics))
	for i := range traffics {
		if traffics[i] != nil {
			trafficByEmail[traffics[i].Email] = traffics[i]
		}
	}
	dbClientTraffics, err = s.adjustTraffics(tx, dbClientTraffics, trafficByEmail)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	for dbTraffic_index := range dbClientTraffics {
		t, ok := trafficByEmail[dbClientTraffics[dbTraffic_index].Email]
		if !ok {
			continue
		}
		dbClientTraffics[dbTraffic_index].Up += t.Up
		dbClientTraffics[dbTraffic_index].Down += t.Down
		dbClientTraffics[dbTraffic_index].AllTime += t.Up + t.Down
		if t.Up+t.Down > 0 {
			onlineClients = append(onlineClients, t.Email)
			dbClientTraffics[dbTraffic_index].LastOnline = now
		}
	}

	// Set onlineUsers; there is no core process when only a sidecar reports traffic
	if p := currentCore(); p != nil {
		p.SetOnlineClients(onlineClients)
	}

	return saveClientTraffics(tx, dbClientTraffics)
}

// saveClientTraffics stays under SQLite's 32766 bind variables: a row takes 18 of them.
func saveClientTraffics(tx *gorm.DB, rows []*xray.ClientTraffic) error {
	for batch := range slices.Chunk(rows, 500) {
		if err := tx.Save(batch).Error; err != nil {
			return err
		}
	}
	return nil
}

func (s *InboundService) adjustTraffics(tx *gorm.DB, dbClientTraffics []*xray.ClientTraffic, sample map[string]*xray.ClientTraffic) ([]*xray.ClientTraffic, error) {
	inboundIds := make([]int, 0, len(dbClientTraffics))
	waiting := map[string]*xray.ClientTraffic{} // not started yet: expiry counts from first use
	for _, dbClientTraffic := range dbClientTraffics {
		// the core reports a counter it once created on every tick, also at zero: only use starts the period
		if t := sample[dbClientTraffic.Email]; dbClientTraffic.ExpiryTime < 0 && t != nil && t.Up+t.Down > 0 {
			inboundIds = append(inboundIds, dbClientTraffic.InboundId)
			waiting[dbClientTraffic.Email] = dbClientTraffic
		}
	}

	if len(inboundIds) > 0 {
		var inbounds []*model.Inbound
		err := tx.Model(model.Inbound{}).Where("id IN ?", uniqueInts(inboundIds)).Find(&inbounds).Error
		if err != nil {
			return nil, err
		}
		for inbound_index := range inbounds {
			settings := map[string]any{}
			json.Unmarshal([]byte(inbounds[inbound_index].Settings), &settings)
			clients, ok := settings["clients"].([]any)
			if ok {
				var newClients []any
				for client_index := range clients {
					c, ok := clients[client_index].(map[string]any)
					if !ok {
						newClients = append(newClients, clients[client_index])
						continue
					}
					email, _ := c["email"].(string)
					if traffic := waiting[email]; traffic != nil && traffic.ExpiryTime < 0 {
						newExpiryTime := time.Now().UnixMilli() - traffic.ExpiryTime
						c["expiryTime"] = newExpiryTime
						c["updated_at"] = time.Now().Unix() * 1000
						traffic.ExpiryTime = newExpiryTime
					}
					// Backfill created_at and updated_at
					if _, ok := c["created_at"]; !ok {
						c["created_at"] = time.Now().Unix() * 1000
					}
					c["updated_at"] = time.Now().Unix() * 1000
					newClients = append(newClients, any(c))
				}
				settings["clients"] = newClients
				modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
				if err != nil {
					return nil, err
				}

				inbounds[inbound_index].Settings = string(modifiedSettings)
			}
		}
		if err = tx.Save(inbounds).Error; err != nil {
			return nil, err
		}
	}

	return dbClientTraffics, nil
}

// withCipher adds what the live AddUser takes from the inbound to a copy of a client:
// the Shadowsocks cipher and the Vision seed.
func withCipher(client map[string]any, settings map[string]any) map[string]any {
	out := maps.Clone(client)
	out["cipher"], _ = settings["method"].(string)
	out["testseed"] = settings["testseed"]
	return out
}

func (s *InboundService) autoRenewClients(tx *gorm.DB, location *time.Location) (bool, int64, error) {
	// check for time expired
	var traffics []*xray.ClientTraffic
	now := time.Now().Unix() * 1000
	var err, err1 error

	err = tx.Model(xray.ClientTraffic{}).Where(autoRenews+" and expiry_time > 0 and expiry_time <= ?", now).
		Where(renewalsLeft).Find(&traffics).Error
	if err != nil {
		return false, 0, err
	}
	// return if there is no client to renew
	if len(traffics) == 0 {
		return false, 0, nil
	}

	var inbound_ids []int
	var inbounds []*model.Inbound
	needRestart := false
	var clientsToAdd []struct {
		protocol string
		tag      string
		client   map[string]any
	}

	byEmail := make(map[string]*xray.ClientTraffic, len(traffics))
	for _, traffic := range traffics {
		inbound_ids = append(inbound_ids, traffic.InboundId)
		byEmail[traffic.Email] = traffic
	}
	// Dedupe so an inbound hosting N expired clients is fetched and saved once
	// per tick instead of N times across chunk boundaries.
	inbound_ids = uniqueInts(inbound_ids)
	// Chunked to stay under SQLite's bind-variable limit when many inbounds
	// are touched in a single tick.
	for _, batch := range chunkInts(inbound_ids, sqliteMaxVars) {
		var page []*model.Inbound
		if err = tx.Model(model.Inbound{}).Where("id IN ?", batch).Find(&page).Error; err != nil {
			return false, 0, err
		}
		inbounds = append(inbounds, page...)
	}
	var renewed []string
	var expiryChanges []model.ClientChange
	for inbound_index := range inbounds {
		settings := map[string]any{}
		json.Unmarshal([]byte(inbounds[inbound_index].Settings), &settings)
		clients, ok := settings["clients"].([]any)
		if !ok { // never save over settings that have no readable client list
			continue
		}
		for client_index := range clients {
			c, _ := clients[client_index].(map[string]any)
			email, _ := c["email"].(string)
			traffic, expired := byEmail[email]
			if !expired {
				continue
			}
			newExpiryTime, renewals := catchUpRenewal(traffic, now, location)
			traffic.ResetCount += renewals
			expiryChanges = append(expiryChanges, clientChanges(
				model.Client{Email: email, ExpiryTime: traffic.ExpiryTime},
				model.Client{Email: email, ExpiryTime: newExpiryTime})...)
			c["expiryTime"] = newExpiryTime
			traffic.ExpiryTime = newExpiryTime
			if newExpiryTime <= now { // the allowance ran out before catching up: stays expired
				continue
			}
			renewed = append(renewed, email)
			traffic.Down = 0
			traffic.Up = 0
			if !traffic.Enable {
				traffic.Enable = true
				c["enable"] = true // or the next config generation drops the client again
				clientsToAdd = append(clientsToAdd,
					struct {
						protocol string
						tag      string
						client   map[string]any
					}{
						protocol: string(inbounds[inbound_index].Protocol),
						tag:      inbounds[inbound_index].Tag,
						client:   withCipher(c, settings), // a copy: c is stored
					})
			}
		}
		settings["clients"] = clients
		newSettings, err := json.MarshalIndent(settings, "", "  ")
		if err != nil {
			return false, 0, err
		}
		inbounds[inbound_index].Settings = string(newSettings)
	}
	err = tx.Save(inbounds).Error
	if err != nil {
		return false, 0, err
	}
	// the rows still hold what was used
	for _, batch := range chunkStrings(renewed, sqliteMaxVars) {
		recordUsage(tx, "renew", "email IN ?", batch)
	}
	recordChanges(tx, expiryChanges)
	err = saveClientTraffics(tx, traffics)
	if err != nil {
		return false, 0, err
	}
	if p := currentCore(); p != nil {
		err1 = s.xrayApi.Init(currentCore().GetAPIPort())
		if err1 != nil {
			return true, int64(len(traffics)), nil
		}
		for _, clientToAdd := range clientsToAdd {
			if clientToAdd.protocol == string(model.SingBox) {
				continue
			}
			err1 = s.xrayApi.AddUser(clientToAdd.protocol, clientToAdd.tag, clientToAdd.client)
			// AmneziaWG peers are applied only when the config is rebuilt
			if err1 != nil || clientToAdd.protocol == string(model.AmneziaWG) {
				needRestart = true
			}
		}
		s.xrayApi.Close()
	}
	return needRestart, int64(len(traffics)), nil
}

func (s *InboundService) disableInvalidInbounds(tx *gorm.DB) (bool, int64, error) {
	now := time.Now().Unix() * 1000
	needRestart := false

	var tags []model.Inbound
	err := tx.Model(model.Inbound{}).
		Select("tag", "protocol", "settings"). // OutsideXray reads the settings
		Where("((total > 0 and up + down >= total) or (expiry_time > 0 and expiry_time <= ?)) and enable = ?", now, true).
		Find(&tags).Error
	if err != nil || len(tags) == 0 {
		return false, 0, err
	}

	result := tx.Model(model.Inbound{}).
		Where("((total > 0 and up + down >= total) or (expiry_time > 0 and expiry_time <= ?)) and enable = ?", now, true).
		Update("enable", false)
	if result.Error != nil {
		return false, 0, result.Error
	}

	if p := currentCore(); p != nil {
		s.xrayApi.Init(currentCore().GetAPIPort())
		for _, row := range tags {
			if row.OutsideXray() {
				// only AmneziaWG needs the config rebuilt, the others watch the database
				needRestart = needRestart || row.Protocol == model.AmneziaWG
				continue
			}
			tag := row.Tag
			err1 := s.xrayApi.DelInbound(tag)
			if err1 == nil {
				logger.Debug("Inbound disabled by api:", tag)
			} else {
				logger.Debug("Error in disabling inbound by api:", err1)
				needRestart = true
			}
		}
		s.xrayApi.Close()
	}

	return needRestart, result.RowsAffected, nil
}

// ClientDisables separates changes to the saved config from clients that
// cannot be disconnected through the live API.
type ClientDisables struct {
	Count    int64
	Fallback bool
}

func selectiveXray(protocol model.Protocol) bool {
	switch protocol {
	case model.VLESS, model.VMESS, model.Trojan, model.Shadowsocks, model.Hysteria, model.Hysteria2, model.WireGuard, model.MASQUE, model.TUIC:
		return supportedXrayVersion((&XrayService{}).GetXrayVersion())
	}
	return false
}

// Keep the reserved user in a multi-user SS2022 listener before removing its
// last real client. An empty listener must never accept the shared server key.
func protectLastClient(db *gorm.DB, api *xray.XrayAPI, in *model.Inbound, supported bool) bool {
	if in.Protocol != model.Shadowsocks {
		return true
	}
	runtime, err := (&InboundService{}).buildRuntimeInboundForAPI(db, in)
	if err != nil {
		return false
	}
	var settings struct {
		Method  string
		Clients []model.Client
	}
	if json.Unmarshal([]byte(runtime.Settings), &settings) != nil {
		return false
	}
	if len(settings.Clients) != 1 || settings.Clients[0].Email != lockedEmail {
		return true
	}
	if !supported {
		return false
	}
	err = api.AddUser(string(in.Protocol), in.Tag, map[string]any{"email": lockedEmail, "password": settings.Clients[0].Password, "cipher": settings.Method})
	return err == nil || status.Convert(err).Message() == "proxy/shadowsocks_2022: user /locked already exists"
}

func (s *InboundService) disableInvalidClients(tx *gorm.DB) (bool, ClientDisables, error) {
	var disabled ClientDisables
	now := time.Now().Unix() * 1000
	needRestart := false

	var clientsToDisable []struct {
		InboundId int
		Email     string
	}

	err := tx.Table("inbounds").
		Select("inbounds.id as inbound_id, client_traffics.email").
		Joins("JOIN client_traffics ON inbounds.id = client_traffics.inbound_id").
		Where("((client_traffics.total > 0 AND client_traffics.up + client_traffics.down >= client_traffics.total) OR (client_traffics.expiry_time > 0 AND client_traffics.expiry_time <= ?)) AND client_traffics.enable = ?", now, true).
		Scan(&clientsToDisable).Error
	if err != nil {
		return false, disabled, err
	}

	if len(clientsToDisable) == 0 {
		return needRestart, disabled, nil
	}

	result := tx.Model(xray.ClientTraffic{}).
		Where("((total > 0 and up + down >= total) or (expiry_time > 0 and expiry_time <= ?)) and enable = ?", now, true).
		Update("enable", false)
	err = result.Error
	disabled.Count = result.RowsAffected
	if err != nil {
		return needRestart, disabled, err
	}

	// Also set enable=false in inbounds.settings JSON so clients are visibly disabled
	inboundEmailMap := make(map[int]map[string]struct{})
	for _, c := range clientsToDisable {
		if inboundEmailMap[c.InboundId] == nil {
			inboundEmailMap[c.InboundId] = make(map[string]struct{})
		}
		inboundEmailMap[c.InboundId][c.Email] = struct{}{}
	}
	inboundIds := make([]int, 0, len(inboundEmailMap))
	for id := range inboundEmailMap {
		inboundIds = append(inboundIds, id)
	}
	var inbounds []*model.Inbound
	if err = tx.Model(model.Inbound{}).Where("id IN ?", inboundIds).Find(&inbounds).Error; err != nil {
		logger.Warning("disableInvalidClients fetch inbounds:", err)
		disabled.Fallback = true
		return true, disabled, err
	}
	for _, inbound := range inbounds {
		settings := map[string]any{}
		if jsonErr := json.Unmarshal([]byte(inbound.Settings), &settings); jsonErr != nil {
			continue
		}
		clients, ok := settings["clients"].([]any)
		if !ok {
			continue
		}
		emailSet := inboundEmailMap[inbound.Id]
		changed := false
		for i := range clients {
			c, ok := clients[i].(map[string]any)
			if !ok {
				continue
			}
			email, _ := c["email"].(string)
			if _, shouldDisable := emailSet[email]; shouldDisable {
				c["enable"] = false
				c["updated_at"] = time.Now().Unix() * 1000
				clients[i] = c
				changed = true
			}
		}
		if changed {
			settings["clients"] = clients
			modifiedSettings, jsonErr := json.MarshalIndent(settings, "", "  ")
			if jsonErr != nil {
				continue
			}
			inbound.Settings = string(modifiedSettings)
		}
	}
	if err = tx.Save(inbounds).Error; err != nil {
		return false, ClientDisables{}, err
	}
	core := currentCore()
	if core != nil {
		s.xrayApi.Init(core.GetAPIPort())
		defer s.xrayApi.Close()
	}
	for _, in := range inbounds {
		if in.Protocol == model.AmneziaWG {
			needRestart = true
			continue
		}
		if core == nil || in.OutsideXray() || in.Protocol == model.MTProto || !in.Enable {
			continue
		}
		supported := selectiveXray(in.Protocol)
		disabled.Fallback = disabled.Fallback || !supported
		if !protectLastClient(tx, &s.xrayApi, in, supported) {
			needRestart = true
			continue
		}
		for email := range inboundEmailMap[in.Id] {
			if err := s.xrayApi.RemoveUser(in.Tag, email); err != nil && !strings.Contains(err.Error(), fmt.Sprintf("User %s not found.", email)) {
				logger.Warning("Xray user removal failed, scheduling a configuration reload")
				needRestart = true
			}
		}
	}

	disabled.Fallback = disabled.Fallback || needRestart
	return needRestart, disabled, nil
}

func (s *InboundService) GetInboundTags() (string, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Select(routedTagColumns).Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return "", err
	}
	tags, _ := json.Marshal(routedTags(inbounds))
	return string(tags), nil
}

// GetClientEmails returns every client email as a JSON array, for pickers.
func (s *InboundService) GetClientEmails() (string, error) {
	emails := []string{}
	err := database.GetDB().Raw(`
		SELECT DISTINCT JSON_EXTRACT(client.value, '$.email') AS email
		FROM inbounds,
			JSON_EACH(JSON_EXTRACT(inbounds.settings, '$.clients')) AS client
		WHERE JSON_EXTRACT(client.value, '$.email') != ''
		ORDER BY email
		`).Scan(&emails).Error
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(emails)
	return string(out), err
}

func (s *InboundService) GetClientReverseTags() (string, error) {
	db := database.GetDB()
	var rawTags []string
	err := db.Raw(`
		SELECT DISTINCT JSON_EXTRACT(client.value, '$.reverse.tag')
		FROM inbounds,
			JSON_EACH(JSON_EXTRACT(inbounds.settings, '$.clients')) AS client
		WHERE inbounds.protocol = 'vless'
		  AND JSON_EXTRACT(client.value, '$.reverse.tag') IS NOT NULL
		  AND JSON_EXTRACT(client.value, '$.reverse.tag') != ''
	`).Scan(&rawTags).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return "[]", err
	}
	result, _ := json.Marshal(rawTags)
	return string(result), nil
}

func (s *InboundService) MigrationRemoveOrphanedTraffics() {
	db := database.GetDB()
	db.Exec(`
		DELETE FROM client_traffics
		WHERE email NOT IN (
			SELECT JSON_EXTRACT(client.value, '$.email')
			FROM inbounds,
				JSON_EACH(JSON_EXTRACT(inbounds.settings, '$.clients')) AS client
		)
	`)
}

func (s *InboundService) AddClientStat(tx *gorm.DB, inboundId int, client *model.Client) error {
	stat := clientStat(inboundId, client)
	return tx.Create(&stat).Error
}
func clientStat(inboundId int, client *model.Client) xray.ClientTraffic {
	clientTraffic := xray.ClientTraffic{}
	clientTraffic.InboundId = inboundId
	clientTraffic.Email = client.Email
	clientTraffic.Total = client.TotalGB
	clientTraffic.ExpiryTime = client.ExpiryTime
	clientTraffic.Enable = client.Enable
	clientTraffic.Up = 0
	clientTraffic.Down = 0
	clientTraffic.Reset = client.Reset
	clientTraffic.ResetMax = client.ResetMax
	clientTraffic.ResetDay = client.ResetDay
	clientTraffic.ResetWeekday = client.ResetWeekday
	clientTraffic.TrafficReset = client.TrafficReset
	clientTraffic.TrafficResetDay = client.TrafficResetDay
	return clientTraffic
}

// UpdateClientStat stores a client's new limits. A shared account that is paused switched its
// members off in the settings only, and an edit sends that back: it is not the client's own state.
func (s *InboundService) UpdateClientStat(tx *gorm.DB, email string, client *model.Client) error {
	result := tx.Model(xray.ClientTraffic{}).
		Where("email = ?", email).
		Updates(map[string]any{
			"enable":            gorm.Expr("CASE WHEN ? OR NOT "+heldByAccount+" THEN ? ELSE enable END", client.Enable, true, client.Enable),
			"email":             client.Email,
			"total":             client.TotalGB,
			"expiry_time":       client.ExpiryTime,
			"reset":             client.Reset,
			"reset_max":         client.ResetMax,
			"reset_day":         client.ResetDay,
			"reset_weekday":     client.ResetWeekday,
			"traffic_reset":     client.TrafficReset,
			"traffic_reset_day": client.TrafficResetDay,
		})
	err := result.Error
	return err
}

func (s *InboundService) UpdateClientIPs(tx *gorm.DB, oldEmail string, newEmail string) error {
	if err := renameClientExtras(tx, oldEmail, newEmail); err != nil {
		return err
	}
	return tx.Model(model.InboundClientIps{}).Where("client_email = ?", oldEmail).Update("client_email", newEmail).Error
}

func (s *InboundService) DelClientStat(tx *gorm.DB, email string) error {
	if err := dropClientExtras(tx, email); err != nil {
		return err
	}
	return tx.Where("email = ?", email).Delete(xray.ClientTraffic{}).Error
}

func (s *InboundService) DelClientIPs(tx *gorm.DB, email string) error {
	return tx.Where("client_email = ?", email).Delete(model.InboundClientIps{}).Error
}

func (s *InboundService) GetClientInboundByTrafficID(trafficId int) (traffic *xray.ClientTraffic, inbound *model.Inbound, err error) {
	db := database.GetDB()
	var traffics []*xray.ClientTraffic
	err = db.Model(xray.ClientTraffic{}).Where("id = ?", trafficId).Find(&traffics).Error
	if err != nil {
		logger.Warningf("Error retrieving ClientTraffic with trafficId %d: %v", trafficId, err)
		return nil, nil, err
	}
	if len(traffics) > 0 {
		inbound, err = s.GetInbound(traffics[0].InboundId)
		return traffics[0], inbound, err
	}
	return nil, nil, nil
}

func (s *InboundService) GetClientInboundByEmail(email string) (traffic *xray.ClientTraffic, inbound *model.Inbound, err error) {
	db := database.GetDB()
	var traffics []*xray.ClientTraffic
	err = db.Model(xray.ClientTraffic{}).Where("email = ?", email).Find(&traffics).Error
	if err != nil {
		logger.Warningf("Error retrieving ClientTraffic with email %s: %v", email, err)
		return nil, nil, err
	}
	if len(traffics) > 0 {
		inbound, err = s.GetInbound(traffics[0].InboundId)
		return traffics[0], inbound, err
	}
	return nil, nil, nil
}

func (s *InboundService) GetClientByEmail(clientEmail string) (*xray.ClientTraffic, *model.Client, error) {
	traffic, inbound, err := s.GetClientInboundByEmail(clientEmail)
	if err != nil {
		return nil, nil, err
	}
	if inbound == nil {
		return nil, nil, common.NewError("Inbound Not Found For Email:", clientEmail)
	}

	clients, err := s.GetClients(inbound)
	if err != nil {
		return nil, nil, err
	}

	for _, client := range clients {
		if client.Email == clientEmail {
			return traffic, &client, nil
		}
	}

	return nil, nil, common.NewError("Client Not Found In Inbound For Email:", clientEmail)
}

func (s *InboundService) SetClientTelegramUserID(trafficId int, tgId int64) (bool, error) {
	traffic, inbound, err := s.GetClientInboundByTrafficID(trafficId)
	if err != nil {
		return false, err
	}
	if inbound == nil {
		return false, common.NewError("Inbound Not Found For Traffic ID:", trafficId)
	}

	clientEmail := traffic.Email

	oldClients, err := s.GetClients(inbound)
	if err != nil {
		return false, err
	}

	clientId := ""

	for _, oldClient := range oldClients {
		if oldClient.Email == clientEmail {
			switch inbound.Protocol {
			case "trojan":
				clientId = oldClient.Password
			case "shadowsocks":
				clientId = oldClient.Email
			default:
				clientId = oldClient.ID
			}
			break
		}
	}

	if len(clientId) == 0 {
		return false, common.NewError("Client Not Found For Email:", clientEmail)
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(inbound.Settings), &settings)
	if err != nil {
		return false, err
	}
	clients, ok := settings["clients"].([]any)
	if !ok { // never save over settings that have no readable client list
		return false, common.NewError("inbound has no client list")
	}
	var newClients []any
	for client_index := range clients {
		c := clients[client_index].(map[string]any)
		if c["email"] == clientEmail {
			c["tgId"] = tgId
			c["updated_at"] = time.Now().Unix() * 1000
			newClients = append(newClients, any(c))
		}
	}
	settings["clients"] = newClients
	modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}
	inbound.Settings = string(modifiedSettings)
	needRestart, err := s.UpdateInboundClient(inbound, clientId)
	return needRestart, err
}

func (s *InboundService) checkIsEnabledByEmail(clientEmail string) (bool, error) {
	_, inbound, err := s.GetClientInboundByEmail(clientEmail)
	if err != nil {
		return false, err
	}
	if inbound == nil {
		return false, common.NewError("Inbound Not Found For Email:", clientEmail)
	}

	clients, err := s.GetClients(inbound)
	if err != nil {
		return false, err
	}

	isEnable := false

	for _, client := range clients {
		if client.Email == clientEmail {
			isEnable = client.Enable
			break
		}
	}

	return isEnable, err
}

// enabledByEmail is checkIsEnabledByEmail for many clients, reading each inbound once.
func (s *InboundService) enabledByEmail(traffics []*xray.ClientTraffic) map[string]bool {
	enabled := map[string]bool{}
	read := map[int]bool{}
	for _, traffic := range traffics {
		if read[traffic.InboundId] {
			continue
		}
		read[traffic.InboundId] = true
		inbound, err := s.GetInbound(traffic.InboundId)
		if err != nil {
			continue
		}
		clients, err := s.GetClients(inbound)
		if err != nil {
			continue
		}
		for _, client := range clients {
			enabled[client.Email] = client.Enable
		}
	}
	return enabled
}

func (s *InboundService) ToggleClientEnableByEmail(clientEmail string) (bool, bool, error) {
	_, inbound, err := s.GetClientInboundByEmail(clientEmail)
	if err != nil {
		return false, false, err
	}
	if inbound == nil {
		return false, false, common.NewError("Inbound Not Found For Email:", clientEmail)
	}

	oldClients, err := s.GetClients(inbound)
	if err != nil {
		return false, false, err
	}

	clientId := ""
	clientOldEnabled := false

	for _, oldClient := range oldClients {
		if oldClient.Email == clientEmail {
			switch inbound.Protocol {
			case "trojan":
				clientId = oldClient.Password
			case "shadowsocks":
				clientId = oldClient.Email
			default:
				clientId = oldClient.ID
			}
			clientOldEnabled = oldClient.Enable
			break
		}
	}

	if len(clientId) == 0 {
		return false, false, common.NewError("Client Not Found For Email:", clientEmail)
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(inbound.Settings), &settings)
	if err != nil {
		return false, false, err
	}
	clients, ok := settings["clients"].([]any)
	if !ok { // never save over settings that have no readable client list
		return false, false, common.NewError("inbound has no client list")
	}
	var newClients []any
	for client_index := range clients {
		c := clients[client_index].(map[string]any)
		if c["email"] == clientEmail {
			c["enable"] = !clientOldEnabled
			c["updated_at"] = time.Now().Unix() * 1000
			newClients = append(newClients, any(c))
		}
	}
	settings["clients"] = newClients
	modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, false, err
	}
	inbound.Settings = string(modifiedSettings)

	needRestart, err := s.UpdateInboundClient(inbound, clientId)
	if err != nil {
		return false, needRestart, err
	}

	return !clientOldEnabled, needRestart, nil
}

// SetClientEnableByEmail sets client enable state to desired value; returns (changed, needRestart, error)
func (s *InboundService) SetClientEnableByEmail(clientEmail string, enable bool) (bool, bool, error) {
	current, err := s.checkIsEnabledByEmail(clientEmail)
	if err != nil {
		return false, false, err
	}
	if current == enable {
		return false, false, nil
	}
	newEnabled, needRestart, err := s.ToggleClientEnableByEmail(clientEmail)
	if err != nil {
		return false, needRestart, err
	}
	return newEnabled == enable, needRestart, nil
}

func (s *InboundService) ResetClientIpLimitByEmail(clientEmail string, count int) (bool, error) {
	_, inbound, err := s.GetClientInboundByEmail(clientEmail)
	if err != nil {
		return false, err
	}
	if inbound == nil {
		return false, common.NewError("Inbound Not Found For Email:", clientEmail)
	}

	oldClients, err := s.GetClients(inbound)
	if err != nil {
		return false, err
	}

	clientId := ""

	for _, oldClient := range oldClients {
		if oldClient.Email == clientEmail {
			switch inbound.Protocol {
			case "trojan":
				clientId = oldClient.Password
			case "shadowsocks":
				clientId = oldClient.Email
			default:
				clientId = oldClient.ID
			}
			break
		}
	}

	if len(clientId) == 0 {
		return false, common.NewError("Client Not Found For Email:", clientEmail)
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(inbound.Settings), &settings)
	if err != nil {
		return false, err
	}
	clients, ok := settings["clients"].([]any)
	if !ok { // never save over settings that have no readable client list
		return false, common.NewError("inbound has no client list")
	}
	var newClients []any
	for client_index := range clients {
		c := clients[client_index].(map[string]any)
		if c["email"] == clientEmail {
			c["limitIp"] = count
			c["updated_at"] = time.Now().Unix() * 1000
			newClients = append(newClients, any(c))
		}
	}
	settings["clients"] = newClients
	modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}
	inbound.Settings = string(modifiedSettings)
	needRestart, err := s.UpdateInboundClient(inbound, clientId)
	return needRestart, err
}

func (s *InboundService) ResetClientExpiryTimeByEmail(clientEmail string, expiry_time int64) (bool, error) {
	_, inbound, err := s.GetClientInboundByEmail(clientEmail)
	if err != nil {
		return false, err
	}
	if inbound == nil {
		return false, common.NewError("Inbound Not Found For Email:", clientEmail)
	}

	oldClients, err := s.GetClients(inbound)
	if err != nil {
		return false, err
	}

	clientId := ""

	for _, oldClient := range oldClients {
		if oldClient.Email == clientEmail {
			switch inbound.Protocol {
			case "trojan":
				clientId = oldClient.Password
			case "shadowsocks":
				clientId = oldClient.Email
			default:
				clientId = oldClient.ID
			}
			break
		}
	}

	if len(clientId) == 0 {
		return false, common.NewError("Client Not Found For Email:", clientEmail)
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(inbound.Settings), &settings)
	if err != nil {
		return false, err
	}
	clients, ok := settings["clients"].([]any)
	if !ok { // never save over settings that have no readable client list
		return false, common.NewError("inbound has no client list")
	}
	var newClients []any
	for client_index := range clients {
		c := clients[client_index].(map[string]any)
		if c["email"] == clientEmail {
			c["expiryTime"] = expiry_time
			c["updated_at"] = time.Now().Unix() * 1000
			newClients = append(newClients, any(c))
		}
	}
	settings["clients"] = newClients
	modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}
	inbound.Settings = string(modifiedSettings)
	needRestart, err := s.UpdateInboundClient(inbound, clientId)
	return needRestart, err
}

func (s *InboundService) ResetClientTrafficLimitByEmail(clientEmail string, totalGB int) (bool, error) {
	if totalGB < 0 {
		return false, common.NewError("totalGB must be >= 0")
	}
	_, inbound, err := s.GetClientInboundByEmail(clientEmail)
	if err != nil {
		return false, err
	}
	if inbound == nil {
		return false, common.NewError("Inbound Not Found For Email:", clientEmail)
	}

	oldClients, err := s.GetClients(inbound)
	if err != nil {
		return false, err
	}

	clientId := ""

	for _, oldClient := range oldClients {
		if oldClient.Email == clientEmail {
			switch inbound.Protocol {
			case "trojan":
				clientId = oldClient.Password
			case "shadowsocks":
				clientId = oldClient.Email
			default:
				clientId = oldClient.ID
			}
			break
		}
	}

	if len(clientId) == 0 {
		return false, common.NewError("Client Not Found For Email:", clientEmail)
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(inbound.Settings), &settings)
	if err != nil {
		return false, err
	}
	clients, ok := settings["clients"].([]any)
	if !ok { // never save over settings that have no readable client list
		return false, common.NewError("inbound has no client list")
	}
	var newClients []any
	for client_index := range clients {
		c := clients[client_index].(map[string]any)
		if c["email"] == clientEmail {
			c["totalGB"] = totalGB * 1024 * 1024 * 1024
			c["updated_at"] = time.Now().Unix() * 1000
			newClients = append(newClients, any(c))
		}
	}
	settings["clients"] = newClients
	modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}
	inbound.Settings = string(modifiedSettings)
	needRestart, err := s.UpdateInboundClient(inbound, clientId)
	return needRestart, err
}

// heldByAccount matches the statistics of a client its shared account has paused.
const heldByAccount = "EXISTS (SELECT 1 FROM account_members m WHERE m.traffic_id = client_traffics.id AND m.inbound_id = client_traffics.inbound_id AND m.held = ?)"

// reenableUsedUp turns clients back on in the inbound settings when a traffic reset is
// about to give them their quota back. disableInvalidClients switched them off there,
// and the generated config skips them until the settings say otherwise.
func (s *InboundService) reenableUsedUp(tx *gorm.DB, where string, args ...any) (bool, error) {
	var rows []xray.ClientTraffic
	err := tx.Where("total > 0 and up + down >= total and (expiry_time <= 0 or expiry_time > ?)", time.Now().UnixMilli()).
		Where("NOT "+heldByAccount, true).
		Where(where, args...).Find(&rows).Error
	if err != nil {
		return false, err
	}
	emails := map[int][]string{}
	for _, row := range rows {
		emails[row.InboundId] = append(emails[row.InboundId], row.Email)
	}
	changed := false
	for inboundId, wanted := range emails {
		var inbound model.Inbound
		if err := tx.First(&inbound, inboundId).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			continue // statistics left over from a deleted inbound
		} else if err != nil {
			return false, err
		}
		settings, ok := enableClients(inbound.Settings, wanted)
		if !ok {
			continue
		}
		if err := tx.Model(model.Inbound{}).Where("id = ?", inboundId).Update("settings", settings).Error; err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

// enableClients sets "enable": true on the named clients and reports whether anything changed.
func enableClients(settings string, emails []string) (string, bool) {
	var parsed map[string]any
	if json.Unmarshal([]byte(settings), &parsed) != nil {
		return settings, false
	}
	changed := false
	clients, _ := parsed["clients"].([]any)
	for _, entry := range clients {
		client, _ := entry.(map[string]any)
		email, _ := client["email"].(string)
		if client["enable"] == false && slices.Contains(emails, email) {
			client["enable"] = true
			changed = true
		}
	}
	out, err := json.MarshalIndent(parsed, "", "  ")
	if !changed || err != nil {
		return settings, false
	}
	return string(out), true
}

func (s *InboundService) ResetClientTrafficByEmail(clientEmail string) error {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return err
	}
	changed := false
	err := database.GetDB().Transaction(func(tx *gorm.DB) (err error) {
		if changed, err = s.reenableUsedUp(tx, "email = ?", clientEmail); err != nil {
			return err
		}
		recordUsage(tx, "reset", "email = ?", clientEmail)
		return tx.Model(xray.ClientTraffic{}).
			Where("email = ?", clientEmail).
			Updates(map[string]any{"enable": true, "up": 0, "down": 0}).Error
	})
	if err == nil && changed {
		isNeedXrayRestart.Store(true)
	}
	return err
}

func addLiveClient(api *xray.XrayAPI, inbound *model.Inbound, client model.Client) error {
	var oldSettings map[string]any
	if err := json.Unmarshal([]byte(inbound.Settings), &oldSettings); err != nil {
		return err
	}
	cipher := ""
	if string(inbound.Protocol) == "shadowsocks" {
		cipher, _ = oldSettings["method"].(string)
	}
	return api.AddUser(string(inbound.Protocol), inbound.Tag, withWireguardAccount(map[string]any{
		"email":    client.Email,
		"id":       client.ID,
		"auth":     client.Auth,
		"security": client.Security,
		"flow":     client.Flow,
		"reverse":  client.Reverse,
		"password": client.Password,
		"cipher":   cipher,
		"testseed": oldSettings["testseed"],
		"testpre":  oldSettings["testpre"],
	}, client))
}

func (s *InboundService) ResetClientTraffic(id int, clientEmail string) (bool, error) {
	// A quota restart must not replace the process after AddUser with a stale config.
	// Match RestartXray -> saveTrafficBeforeStop -> AddTraffic lock order.
	lock.Lock()
	defer lock.Unlock()
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return false, err
	}
	needRestart := false

	// before the settings are read below, so a used-up client counts as enabled again
	if _, err := s.reenableUsedUp(database.GetDB(), "email = ?", clientEmail); err != nil {
		return false, err
	}

	traffic, err := s.GetClientTrafficByEmail(clientEmail)
	if err != nil {
		return false, err
	}

	if !traffic.Enable {
		inbound, err := s.GetInbound(id)
		if err != nil {
			return false, err
		}
		clients, err := s.GetClients(inbound)
		if err != nil {
			return false, err
		}
		for _, client := range clients {
			if client.Email == clientEmail && client.Enable {
				if inbound.OutsideXray() || inbound.Protocol == model.MTProto {
					needRestart = inbound.Protocol == model.AmneziaWG
					break
				}
				s.xrayApi.Init(currentCore().GetAPIPort())
				err1 := addLiveClient(&s.xrayApi, inbound, client)
				if err1 == nil {
					logger.Debug("Client enabled due to reset traffic:", clientEmail)
				} else {
					logger.Debug("Error in enabling client by api:", err1)
					needRestart = true
				}
				s.xrayApi.Close()
				break
			}
		}
	}

	traffic.Up = 0
	traffic.Down = 0
	traffic.Enable = true

	err = database.GetDB().Transaction(func(tx *gorm.DB) error {
		recordUsage(tx, "reset", "email = ?", clientEmail)
		return tx.Save(traffic).Error
	})
	if err != nil {
		return false, err
	}

	return needRestart, nil
}

func (s *InboundService) ResetAllClientTraffics(id int) error {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return err
	}
	db := database.GetDB()
	now := time.Now().Unix() * 1000

	return db.Transaction(func(tx *gorm.DB) error {
		whereText := "inbound_id "
		if id == -1 {
			whereText += " > ?"
		} else {
			whereText += " = ?"
		}

		changed, err := s.reenableUsedUp(tx, whereText, id)
		if err != nil {
			return err
		}
		if changed {
			isNeedXrayRestart.Store(true) // applied by the 30s job, after this commits
		}

		recordUsage(tx, "reset", whereText, id)

		// Reset client traffics
		result := tx.Model(xray.ClientTraffic{}).
			Where(whereText, id).
			Updates(map[string]any{"enable": true, "up": 0, "down": 0})

		if result.Error != nil {
			return result.Error
		}

		// Update lastTrafficResetTime for the inbound(s)
		inboundWhereText := "id "
		if id == -1 {
			inboundWhereText += " > ?"
		} else {
			inboundWhereText += " = ?"
		}

		result = tx.Model(model.Inbound{}).
			Where(inboundWhereText, id).
			Update("last_traffic_reset_time", now)

		return result.Error
	})
}

// reenableUsedUpInbounds turns back on the inbounds their own traffic cap switched off,
// before a reset zeroes the counters that tell them from hand-disabled ones.
func reenableUsedUpInbounds(db *gorm.DB, where string, arg any) error {
	result := db.Model(model.Inbound{}).
		Where(where, arg).
		Where("enable = ? and total > 0 and up + down >= total and (expiry_time <= 0 or expiry_time > ?)", false, time.Now().UnixMilli()).
		Update("enable", true)
	if result.RowsAffected > 0 {
		isNeedXrayRestart.Store(true)
	}
	return result.Error
}

func (s *InboundService) ResetAllTraffics() error {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return err
	}
	db := database.GetDB()
	if err := reenableUsedUpInbounds(db, "user_id > ?", 0); err != nil {
		return err
	}

	result := db.Model(model.Inbound{}).
		Where("user_id > ?", 0).
		Updates(map[string]any{"up": 0, "down": 0})

	err := result.Error
	return err
}

func (s *InboundService) ResetInboundTraffic(id int) error {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return err
	}
	db := database.GetDB()
	if err := reenableUsedUpInbounds(db, "id = ?", id); err != nil {
		return err
	}

	result := db.Model(model.Inbound{}).
		Where("id = ?", id).
		Updates(map[string]any{"up": 0, "down": 0})

	return result.Error
}

// ResetPeriodicClientTraffics is the client half of a scheduled inbound reset. With
// periodicResetKeepUsage, or the inbound's own switch, it only records the reset time.
func (s *InboundService) ResetPeriodicClientTraffics(id int) error {
	keep, err := (&SettingService{}).GetPeriodicResetKeepUsage()
	if err != nil {
		return err // never zero usage the admin may have asked to keep
	}
	if !keep {
		inbound, err := s.GetInbound(id)
		if err != nil {
			return err
		}
		keep = inbound.KeepClientUsage
	}
	if !keep {
		return s.ResetAllClientTraffics(id)
	}
	return database.GetDB().Model(model.Inbound{}).Where("id = ?", id).
		Update("last_traffic_reset_time", time.Now().UnixMilli()).Error
}

// a client with its own cycle gets its quota back, so a used-up one is not depleted
const noOwnCycle = " and coalesce(client_traffics.traffic_reset, '') in ('', 'never')"

const depletedClause = " and ((expiry_time > 0 and expiry_time <= ?) or (total > 0 and up + down >= total" + noOwnCycle +
	" and not exists (select 1 from inbounds where inbounds.id = client_traffics.inbound_id" +
	" and coalesce(inbounds.traffic_reset, '') not in ('', 'never') and not coalesce(inbounds.keep_client_usage, 0))))"

// with periodicResetKeepUsage no reset gives a used-up quota back, so periodic inbounds are no exception
const depletedKeptUsageClause = " and ((expiry_time > 0 and expiry_time <= ?) or (total > 0 and up + down >= total" + noOwnCycle + "))"

func (s *InboundService) DelDepletedClients(id int) error {
	whereText := "(not " + autoRenews + " or not " + renewalsLeft + ") and inbound_id "
	if id < 0 {
		whereText += "> ?"
	} else {
		whereText += "= ?"
	}

	clause := depletedClause
	keep, err := (&SettingService{}).GetPeriodicResetKeepUsage()
	if err != nil {
		return err
	}
	if keep {
		clause = depletedKeptUsageClause
	}

	var emptied []int
	err = func() error { // the lock ends before DelInbound below, which takes it itself
		inboundWrites.Lock()
		defer inboundWrites.Unlock()
		return database.GetDB().Transaction(func(tx *gorm.DB) error {
			// A used-up quota comes back with the inbound's periodic traffic reset, so keep those clients.
			now := time.Now().Unix() * 1000
			depletedClients := []xray.ClientTraffic{}
			err := tx.Model(xray.ClientTraffic{}).
				Where(whereText+clause, id, now).
				Select("inbound_id, GROUP_CONCAT(email) as email").
				Group("inbound_id").
				Find(&depletedClients).Error
			if err != nil {
				return err
			}

			for _, depletedClient := range depletedClients {
				emails := strings.Split(depletedClient.Email, ",")
				oldInbound := &model.Inbound{}
				if err := tx.First(oldInbound, depletedClient.InboundId).Error; err != nil {
					return err
				}
				var oldSettings map[string]any
				if err := json.Unmarshal([]byte(oldInbound.Settings), &oldSettings); err != nil {
					return err
				}
				oldClients, ok := oldSettings["clients"].([]any)
				if !ok { // never save over settings that have no readable client list
					continue
				}
				var newClients []any
				for _, client := range oldClients {
					c, _ := client.(map[string]any)
					email, _ := c["email"].(string)
					if !slices.Contains(emails, email) {
						newClients = append(newClients, client)
					}
				}
				if len(newClients) == 0 && oldInbound.Protocol == model.WireGuard {
					newClients = []any{} // its peers keep the inbound in use
				}
				if newClients == nil {
					emptied = append(emptied, oldInbound.Id)
					continue
				}
				oldSettings["clients"] = newClients
				newSettings, err := json.MarshalIndent(oldSettings, "", "  ")
				if err != nil {
					return err
				}
				oldInbound.Settings = string(newSettings)
				if err := tx.Save(oldInbound).Error; err != nil {
					return err
				}
				// statistics go only for the clients removed here
				if err := dropClientExtras(tx, emails...); err != nil {
					return err
				}
				for _, batch := range chunkStrings(emails, sqliteMaxVars) {
					err = tx.Where("inbound_id = ? and email in ?", oldInbound.Id, batch).Delete(xray.ClientTraffic{}).Error
					if err != nil {
						return err
					}
				}
			}
			return nil
		})
	}()
	if err != nil {
		return err
	}

	// an inbound with no client left goes as a whole, outside the transaction
	for _, inboundId := range emptied {
		if _, err := s.DelInbound(inboundId); err != nil {
			return err
		}
	}
	return nil
}

// GetClientTrafficsBySubID returns the statistics of the clients sharing a subscription id.
func (s *InboundService) GetClientTrafficsBySubID(subId string) ([]*xray.ClientTraffic, error) {
	traffics := []*xray.ClientTraffic{}
	if subId == "" {
		return traffics, nil
	}
	err := database.GetDB().Where(`email in (
		SELECT JSON_EXTRACT(client.value, '$.email')
		FROM inbounds, JSON_EACH(CASE WHEN JSON_VALID(inbounds.settings) THEN inbounds.settings ELSE '{}' END, '$.clients') AS client
		WHERE JSON_EXTRACT(client.value, '$.subId') = ?)`, subId).Find(&traffics).Error
	return traffics, err
}

func (s *InboundService) GetClientTrafficTgBot(tgId int64) ([]*xray.ClientTraffic, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound

	// Retrieve inbounds where settings contain the given tgId
	err := db.Model(model.Inbound{}).Where("settings LIKE ?", fmt.Sprintf(`%%"tgId":%%%d%%`, tgId)). /* spaced or compact; matched exactly below */ Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		logger.Errorf("Error retrieving inbounds with tgId %d: %v", tgId, err)
		return nil, err
	}

	var emails []string
	for _, inbound := range inbounds {
		clients, err := s.GetClients(inbound)
		if err != nil {
			logger.Errorf("Error retrieving clients for inbound %d: %v", inbound.Id, err)
			continue
		}
		for _, client := range clients {
			if client.TgID == tgId {
				emails = append(emails, client.Email)
			}
		}
	}

	// Chunked to stay under SQLite's bind-variable limit when a single Telegram
	// account owns thousands of clients across inbounds.
	uniqEmails := uniqueNonEmptyStrings(emails)
	traffics := make([]*xray.ClientTraffic, 0, len(uniqEmails))
	for _, batch := range chunkStrings(uniqEmails, sqliteMaxVars) {
		var page []*xray.ClientTraffic
		if err = db.Model(xray.ClientTraffic{}).Where("email IN ?", batch).Find(&page).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				continue
			}
			logger.Errorf("Error retrieving ClientTraffic for emails %v: %v", batch, err)
			return nil, err
		}
		traffics = append(traffics, page...)
	}
	if len(traffics) == 0 {
		logger.Warning("No ClientTraffic records found for emails:", emails)
		return nil, nil
	}

	// Populate UUID and other client data for each traffic record
	for i := range traffics {
		if ct, client, e := s.GetClientByEmail(traffics[i].Email); e == nil && ct != nil && client != nil {
			traffics[i].Enable = client.Enable
			traffics[i].UUID = client.ID
			traffics[i].SubId = client.SubID
		}
	}

	return traffics, nil
}

// sqliteMaxVars is a safe ceiling for the number of bind parameters in a
// single SQL statement. SQLite's SQLITE_MAX_VARIABLE_NUMBER is 999 on builds
// before 3.32 and 32766 after; staying under 999 keeps queries portable
// across forks/old binaries and also bounds per-query memory on truly large
// installs (>32k clients) where even modern SQLite would refuse a single IN.
const sqliteMaxVars = 900

// uniqueNonEmptyStrings returns a deduplicated copy of in with empty strings
// removed, preserving the order of first occurrence.
func uniqueNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// uniqueInts returns a deduplicated copy of in, preserving order of first occurrence.
func uniqueInts(in []int) []int {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// chunkStrings splits s into consecutive sub-slices of at most size elements.
// Returns nil for an empty input or non-positive size.
func chunkStrings(s []string, size int) [][]string {
	if size <= 0 || len(s) == 0 {
		return nil
	}
	out := make([][]string, 0, (len(s)+size-1)/size)
	for i := 0; i < len(s); i += size {
		end := i + size
		if end > len(s) {
			end = len(s)
		}
		out = append(out, s[i:end])
	}
	return out
}

// chunkInts splits s into consecutive sub-slices of at most size elements.
// Returns nil for an empty input or non-positive size.
func chunkInts(s []int, size int) [][]int {
	if size <= 0 || len(s) == 0 {
		return nil
	}
	out := make([][]int, 0, (len(s)+size-1)/size)
	for i := 0; i < len(s); i += size {
		end := i + size
		if end > len(s) {
			end = len(s)
		}
		out = append(out, s[i:end])
	}
	return out
}

// GetActiveClientTraffics returns the absolute ClientTraffic rows for the given
// emails. Used by the WebSocket delta path to push per-client absolute
// counters without re-serializing the full inbound list. The query is chunked
// to stay under SQLite's bind-variable limit on very large active sets.
// Empty input returns (nil, nil).
func (s *InboundService) GetActiveClientTraffics(emails []string) ([]*xray.ClientTraffic, error) {
	uniq := uniqueNonEmptyStrings(emails)
	if len(uniq) == 0 {
		return nil, nil
	}
	db := database.GetDB()
	traffics := make([]*xray.ClientTraffic, 0, len(uniq))
	for _, batch := range chunkStrings(uniq, sqliteMaxVars) {
		var page []*xray.ClientTraffic
		if err := db.Model(xray.ClientTraffic{}).Where("email IN ?", batch).Find(&page).Error; err != nil {
			return nil, err
		}
		traffics = append(traffics, page...)
	}
	return traffics, nil
}

// InboundTrafficSummary is the minimal projection of an inbound's traffic
// counters used by the WebSocket delta path. Excludes Settings/StreamSettings
// blobs so the broadcast stays compact even with many inbounds.
type InboundTrafficSummary struct {
	Id      int   `json:"id"`
	Up      int64 `json:"up"`
	Down    int64 `json:"down"`
	Total   int64 `json:"total"`
	AllTime int64 `json:"allTime"`
	Enable  bool  `json:"enable"`
}

// GetInboundsTrafficSummary returns inbound-level absolute traffic counters
// (no per-client expansion). Companion to GetActiveClientTraffics — together
// they replace the heavy "full inbound list" broadcast on each cron tick.
func (s *InboundService) GetInboundsTrafficSummary() ([]InboundTrafficSummary, error) {
	db := database.GetDB()
	var summaries []InboundTrafficSummary
	if err := db.Model(&model.Inbound{}).
		Select("id, up, down, total, all_time, enable").
		Find(&summaries).Error; err != nil {
		return nil, err
	}
	return summaries, nil
}

func (s *InboundService) GetClientTrafficByEmail(email string) (traffic *xray.ClientTraffic, err error) {
	// Prefer retrieving along with client to reflect actual enabled state from inbound settings
	t, client, err := s.GetClientByEmail(email)
	if err != nil {
		logger.Warningf("Error retrieving ClientTraffic with email %s: %v", email, err)
		return nil, err
	}
	if t != nil && client != nil {
		t.UUID = client.ID
		t.SubId = client.SubID
		return t, nil
	}
	return nil, nil
}

func (s *InboundService) UpdateClientTrafficByEmail(email string, upload int64, download int64) error {
	db := database.GetDB()

	// Keep all_time monotonic: it represents historical cumulative usage and
	// must never be less than the currently-tracked up+down. Without this,
	// the UI showed "Общий трафик" (allTime) below the live consumed value
	// after admins manually edited a client's counters.
	result := db.Model(xray.ClientTraffic{}).
		Where("email = ?", email).
		Updates(map[string]any{
			"up":       upload,
			"down":     download,
			"all_time": gorm.Expr("CASE WHEN COALESCE(all_time, 0) < ? THEN ? ELSE all_time END", upload+download, upload+download),
		})

	err := result.Error
	if err != nil {
		logger.Warningf("Error updating ClientTraffic with email %s: %v", email, err)
		return err
	}
	return nil
}

func (s *InboundService) GetClientTrafficByID(id string) ([]xray.ClientTraffic, error) {
	db := database.GetDB()
	var traffics []xray.ClientTraffic

	err := db.Model(xray.ClientTraffic{}).Where(`email IN(
		SELECT JSON_EXTRACT(client.value, '$.email') as email
		FROM inbounds,
	  	JSON_EACH(JSON_EXTRACT(inbounds.settings, '$.clients')) AS client
		WHERE
	  	JSON_EXTRACT(client.value, '$.id') in (?)
		)`, id).Find(&traffics).Error

	if err != nil {
		logger.Debug(err)
		return nil, err
	}
	// Reconcile enable flag with client settings per email to avoid stale DB value
	for i := range traffics {
		if ct, client, e := s.GetClientByEmail(traffics[i].Email); e == nil && ct != nil && client != nil {
			traffics[i].Enable = client.Enable
			traffics[i].UUID = client.ID
			traffics[i].SubId = client.SubID
		}
	}
	return traffics, err
}

func (s *InboundService) SearchClientTraffic(query string) (traffic *xray.ClientTraffic, err error) {
	db := database.GetDB()
	inbound := &model.Inbound{}
	traffic = &xray.ClientTraffic{}

	// Search for inbound settings that contain the query
	err = db.Model(model.Inbound{}).Where("settings LIKE ?", "%\""+query+"\"%").First(inbound).Error
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			logger.Warningf("Inbound settings containing query %s not found: %v", query, err)
			return nil, err
		}
		logger.Errorf("Error searching for inbound settings with query %s: %v", query, err)
		return nil, err
	}

	traffic.InboundId = inbound.Id

	// Unmarshal settings to get clients
	settings := map[string][]model.Client{}
	if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
		logger.Errorf("Error unmarshalling inbound settings for inbound ID %d: %v", inbound.Id, err)
		return nil, err
	}

	clients := settings["clients"]
	for _, client := range clients {
		if (client.ID == query || client.Password == query) && client.Email != "" {
			traffic.Email = client.Email
			break
		}
	}

	if traffic.Email == "" {
		logger.Warningf("No client found with query %s in inbound ID %d", query, inbound.Id)
		return nil, gorm.ErrRecordNotFound
	}

	// Retrieve ClientTraffic based on the found email
	err = db.Model(xray.ClientTraffic{}).Where("email = ?", traffic.Email).First(traffic).Error
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			logger.Warningf("ClientTraffic for email %s not found: %v", traffic.Email, err)
			return nil, err
		}
		logger.Errorf("Error retrieving ClientTraffic for email %s: %v", traffic.Email, err)
		return nil, err
	}

	return traffic, nil
}

func (s *InboundService) GetInboundClientIps(clientEmail string) (string, error) {
	db := database.GetDB()
	InboundClientIps := &model.InboundClientIps{}
	err := db.Model(model.InboundClientIps{}).Where("client_email = ?", clientEmail).First(InboundClientIps).Error
	if err != nil {
		return "", err
	}

	if InboundClientIps.Ips == "" {
		return "", nil
	}

	// Try to parse as new format (with timestamps)
	type IPWithTimestamp struct {
		IP        string `json:"ip"`
		Timestamp int64  `json:"timestamp"`
	}

	var ipsWithTime []IPWithTimestamp
	err = json.Unmarshal([]byte(InboundClientIps.Ips), &ipsWithTime)

	// If successfully parsed as new format, return with timestamps
	if err == nil && len(ipsWithTime) > 0 {
		return InboundClientIps.Ips, nil
	}

	// Otherwise, assume it's old format (simple string array)
	// Try to parse as simple array and convert to new format
	var oldIps []string
	err = json.Unmarshal([]byte(InboundClientIps.Ips), &oldIps)
	if err == nil && len(oldIps) > 0 {
		// Convert old format to new format with current timestamp
		newIpsWithTime := make([]IPWithTimestamp, len(oldIps))
		for i, ip := range oldIps {
			newIpsWithTime[i] = IPWithTimestamp{
				IP:        ip,
				Timestamp: time.Now().Unix(),
			}
		}
		result, _ := json.Marshal(newIpsWithTime)
		return string(result), nil
	}

	// Return as-is if parsing fails
	return InboundClientIps.Ips, nil
}

func (s *InboundService) ClearClientIps(clientEmail string) error {
	db := database.GetDB()

	result := db.Model(model.InboundClientIps{}).
		Where("client_email = ?", clientEmail).
		Update("ips", "")
	err := result.Error
	if err != nil {
		return err
	}
	return nil
}

func (s *InboundService) SearchInbounds(query string) ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Preload("ClientStats").Where("remark like ?", "%"+query+"%").Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	return inbounds, nil
}

func (s *InboundService) MigrationRequirements() (err error) {
	db := database.GetDB()
	tx := db.Begin()
	if tx.Error != nil {
		return tx.Error
	}
	defer func() {
		if err == nil {
			if err = tx.Commit().Error; err != nil {
				return
			}
			if dbErr := db.Exec(`VACUUM "main"`).Error; dbErr != nil {
				logger.Warningf("VACUUM failed: %v", dbErr)
			}
		} else {
			tx.Rollback()
		}
	}()

	// Calculate and backfill all_time from up+down for inbounds and clients
	err = tx.Exec(`
		UPDATE inbounds
		SET all_time = IFNULL(up, 0) + IFNULL(down, 0)
		WHERE IFNULL(all_time, 0) = 0 AND (IFNULL(up, 0) + IFNULL(down, 0)) > 0
	`).Error
	if err != nil {
		return
	}
	err = tx.Exec(`
		UPDATE client_traffics
		SET all_time = IFNULL(up, 0) + IFNULL(down, 0)
		WHERE IFNULL(all_time, 0) = 0 AND (IFNULL(up, 0) + IFNULL(down, 0)) > 0
	`).Error

	if err != nil {
		return
	}

	// Fix inbounds based problems
	var inbounds []*model.Inbound
	err = tx.Model(model.Inbound{}).Where("protocol IN (?)", []string{"vmess", "vless", "trojan"}).Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return
	}
	for inbound_index := range inbounds {
		settings := map[string]any{}
		json.Unmarshal([]byte(inbounds[inbound_index].Settings), &settings)
		clients, ok := settings["clients"].([]any)
		if ok {
			// Fix Client configuration problems
			var newClients []any
			for client_index := range clients {
				c := clients[client_index].(map[string]any)

				// Add email='' if it is not exists
				if _, ok := c["email"]; !ok {
					c["email"] = ""
				}

				// Convert string tgId to int64
				numericTgID(c)

				// Remove "flow": "xtls-rprx-direct"
				if _, ok := c["flow"]; ok {
					if c["flow"] == "xtls-rprx-direct" {
						c["flow"] = ""
					}
				}
				// Backfill created_at and updated_at
				if _, ok := c["created_at"]; !ok {
					c["created_at"] = time.Now().Unix() * 1000
				}
				c["updated_at"] = time.Now().Unix() * 1000
				newClients = append(newClients, any(c))
			}
			settings["clients"] = newClients
			modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
			if err != nil {
				return err
			}

			inbounds[inbound_index].Settings = string(modifiedSettings)
		}

		// Add client traffic row for all clients which has email
		modelClients, err := s.GetClients(inbounds[inbound_index])
		if err != nil { // broken settings of one inbound must not keep the others from the upgrade
			logger.Warningf("inbound %d not migrated: %v", inbounds[inbound_index].Id, err)
			continue
		}
		for _, modelClient := range modelClients {
			if len(modelClient.Email) > 0 {
				var count int64
				if err := tx.Model(xray.ClientTraffic{}).Where("email = ?", modelClient.Email).Count(&count).Error; err != nil {
					return err
				}
				if count == 0 {
					if err := s.AddClientStat(tx, inbounds[inbound_index].Id, &modelClient); err != nil {
						return err
					}
				}
			}
		}
	}
	if len(inbounds) > 0 {
		if err = tx.Save(inbounds).Error; err != nil {
			return
		}
	}

	// Remove orphaned traffics
	if err = tx.Where("inbound_id = 0").Delete(xray.ClientTraffic{}).Error; err != nil {
		return
	}

	// Migrate old MultiDomain to External Proxy
	var externalProxy []struct {
		Id             int
		Port           int
		StreamSettings []byte
	}
	err = tx.Raw(`select id, port, stream_settings
	from inbounds
	WHERE protocol in ('vmess','vless','trojan')
	  AND json_extract(stream_settings, '$.security') = 'tls'
	  AND json_extract(stream_settings, '$.tlsSettings.settings.domains') IS NOT NULL`).Scan(&externalProxy).Error
	if err != nil || len(externalProxy) == 0 {
		return
	}

	for _, ep := range externalProxy {
		var reverses any
		var stream map[string]any
		json.Unmarshal(ep.StreamSettings, &stream)
		if tlsSettings, ok := stream["tlsSettings"].(map[string]any); ok {
			if settings, ok := tlsSettings["settings"].(map[string]any); ok {
				if domains, ok := settings["domains"].([]any); ok {
					for _, domain := range domains {
						if domainMap, ok := domain.(map[string]any); ok {
							domainMap["forceTls"] = "same"
							domainMap["port"] = ep.Port
							domainMap["dest"] = domainMap["domain"].(string)
							delete(domainMap, "domain")
						}
					}
				}
				reverses = settings["domains"]
				delete(settings, "domains")
			}
		}
		stream["externalProxy"] = reverses
		newStream, _ := json.MarshalIndent(stream, " ", "  ")
		if err = tx.Model(model.Inbound{}).Where("id = ?", ep.Id).Update("stream_settings", newStream).Error; err != nil {
			return
		}
	}

	err = tx.Raw(`UPDATE inbounds
	SET tag = REPLACE(tag, '0.0.0.0:', '')
	WHERE INSTR(tag, '0.0.0.0:') > 0;`).Error
	return
}

func (s *InboundService) MigrateDB() error {
	if err := s.MigrationRequirements(); err != nil {
		return err
	}
	s.MigrationRemoveOrphanedTraffics()
	return nil
}

func (s *InboundService) GetOnlineClients() []string {
	var online []string
	if p := currentCore(); p != nil {
		online = slices.Clone(p.GetOnlineClients())
	}
	return append(online, amneziawgkern.GetCollector().OnlineEmails(time.Now())...)
}

func (s *InboundService) GetClientsLastOnline() (map[string]int64, error) {
	db := database.GetDB()
	var rows []xray.ClientTraffic
	err := db.Model(&xray.ClientTraffic{}).Select("email, last_online").Find(&rows).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	result := make(map[string]int64, len(rows))
	for _, r := range rows {
		result[r.Email] = r.LastOnline
	}
	return result, nil
}

func (s *InboundService) FilterAndSortClientEmails(emails []string) ([]string, []string, error) {
	db := database.GetDB()

	// Step 1: Get ClientTraffic records for emails in the input list.
	// Chunked to stay under SQLite's bind-variable limit on huge inputs.
	uniqEmails := uniqueNonEmptyStrings(emails)
	clients := make([]xray.ClientTraffic, 0, len(uniqEmails))
	for _, batch := range chunkStrings(uniqEmails, sqliteMaxVars) {
		var page []xray.ClientTraffic
		if err := db.Where("email IN ?", batch).Find(&page).Error; err != nil && err != gorm.ErrRecordNotFound {
			return nil, nil, err
		}
		clients = append(clients, page...)
	}

	// Step 2: Sort clients by (Up + Down) descending
	sort.Slice(clients, func(i, j int) bool {
		return (clients[i].Up + clients[i].Down) > (clients[j].Up + clients[j].Down)
	})

	// Step 3: Extract sorted valid emails and track found ones
	validEmails := make([]string, 0, len(clients))
	found := make(map[string]bool)
	for _, client := range clients {
		validEmails = append(validEmails, client.Email)
		found[client.Email] = true
	}

	// Step 4: Identify emails that were not found in the database
	extraEmails := make([]string, 0)
	for _, email := range emails {
		if !found[email] {
			extraEmails = append(extraEmails, email)
		}
	}

	return validEmails, extraEmails, nil
}
func (s *InboundService) DelInboundClientByEmail(inboundId int, email string) (bool, error) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if err := s.settlePending(); err != nil {
		return false, err
	}
	oldInbound, err := s.GetInbound(inboundId)
	if err != nil {
		logger.Error("Load Old Data Error")
		return false, err
	}

	var settings map[string]any
	if err := json.Unmarshal([]byte(oldInbound.Settings), &settings); err != nil {
		return false, err
	}

	interfaceClients, ok := settings["clients"].([]any)
	if !ok {
		return false, common.NewError("invalid clients format in inbound settings")
	}

	var newClients []any
	needApiDel := false
	found := false

	for _, client := range interfaceClients {
		c, ok := client.(map[string]any)
		if !ok {
			continue
		}
		if cEmail, ok := c["email"].(string); ok && cEmail == email {
			// matched client, drop it
			found = true
			needApiDel, _ = c["enable"].(bool)
		} else {
			newClients = append(newClients, client)
		}
	}

	if !found {
		return false, common.NewError(fmt.Sprintf("client with email %s not found", email))
	}
	if len(newClients) == 0 {
		// a WireGuard inbound may be left with its peers only
		if oldInbound.Protocol == model.SingBox {
			oldInbound.Enable = false
		} else if oldInbound.Protocol != model.WireGuard {
			return false, common.NewError("no client remained in Inbound")
		}
		newClients = []any{}
	}

	settings["clients"] = newClients
	newSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}

	oldInbound.Settings = string(newSettings)

	db := database.GetDB()

	// remove IP bindings
	if err := s.DelClientIPs(db, email); err != nil {
		logger.Error("Error in delete client IPs")
		return false, err
	}

	needRestart := oldInbound.Protocol == model.AmneziaWG

	// remove stats too
	if len(email) > 0 {
		traffic, err := s.GetClientTrafficByEmail(email)
		if err != nil {
			return false, err
		}
		if traffic != nil {
			if err := s.DelClientStat(db, email); err != nil {
				logger.Error("Delete stats Data Error")
				return false, err
			}
		}

		if needApiDel && oldInbound.Protocol != model.TrustTunnel && oldInbound.Protocol != model.Mieru && oldInbound.Protocol != model.SingBox {
			s.xrayApi.Init(currentCore().GetAPIPort())
			if err1 := s.xrayApi.RemoveUser(oldInbound.Tag, email); err1 == nil {
				logger.Debug("Client deleted by api:", email)
				needRestart = false
			} else {
				if strings.Contains(err1.Error(), fmt.Sprintf("User %s not found.", email)) {
					logger.Debug("User is already deleted. Nothing to do more...")
				} else {
					logger.Debug("Error in deleting client by api:", err1)
					needRestart = true
				}
			}
			s.xrayApi.Close()
		}
	}

	if err := db.Save(oldInbound).Error; err != nil {
		return needRestart, err
	}
	if oldInbound.Protocol == model.SingBox {
		return false, syncSing(oldInbound.Id, false)
	}
	if oldInbound.Protocol == model.Mieru {
		return false, syncTrust(0)
	}
	return needRestart || s.needsLock(db, oldInbound.Id), nil
}

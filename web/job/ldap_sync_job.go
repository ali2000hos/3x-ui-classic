package job

import (
	"time"

	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	ldaputil "github.com/mhsanaei/3x-ui/v2/util/ldap"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"strconv"

	"github.com/google/uuid"
)

var DefaultTruthyValues = []string{"true", "1", "yes", "on"}

type LdapSyncJob struct {
	settingService service.SettingService
	inboundService service.InboundService
	xrayService    service.XrayService
}

// --- Helper functions for mustGet ---
func mustGetString(fn func() (string, error)) string {
	v, err := fn()
	if err != nil {
		panic(err)
	}
	return v
}

func mustGetInt(fn func() (int, error)) int {
	v, err := fn()
	if err != nil {
		panic(err)
	}
	return v
}

func mustGetBool(fn func() (bool, error)) bool {
	v, err := fn()
	if err != nil {
		panic(err)
	}
	return v
}

func mustGetStringOr(fn func() (string, error), fallback string) string {
	v, err := fn()
	if err != nil || v == "" {
		return fallback
	}
	return v
}

func NewLdapSyncJob() *LdapSyncJob {
	return new(LdapSyncJob)
}

func (j *LdapSyncJob) Run() {
	logger.Info("LDAP sync job started")

	enabled, err := j.settingService.GetLdapEnable()
	if err != nil || !enabled {
		logger.Warning("LDAP disabled or failed to fetch flag")
		return
	}

	// --- LDAP fetch ---
	cfg := ldaputil.Config{
		Host:        mustGetString(j.settingService.GetLdapHost),
		Port:        mustGetInt(j.settingService.GetLdapPort),
		UseTLS:      mustGetBool(j.settingService.GetLdapUseTLS),
		InsecureTLS: mustGetBool(j.settingService.GetLdapInsecureTLS),
		BindDN:      mustGetString(j.settingService.GetLdapBindDN),
		Password:    mustGetString(j.settingService.GetLdapPassword),
		BaseDN:      mustGetString(j.settingService.GetLdapBaseDN),
		UserFilter:  mustGetString(j.settingService.GetLdapUserFilter),
		UserAttr:    mustGetString(j.settingService.GetLdapUserAttr),
		FlagField:   mustGetStringOr(j.settingService.GetLdapFlagField, mustGetString(j.settingService.GetLdapVlessField)),
		TruthyVals:  splitCsv(mustGetString(j.settingService.GetLdapTruthyValues)),
		Invert:      mustGetBool(j.settingService.GetLdapInvertFlag),
	}

	flags, err := ldaputil.FetchVlessFlags(cfg)
	if err != nil {
		logger.Warning("LDAP fetch failed:", err)
		return
	}
	logger.Infof("Fetched %d LDAP flags", len(flags))

	// --- Load all inbounds and all clients once ---
	inboundTags := splitCsv(mustGetString(j.settingService.GetLdapInboundTags))
	inbounds, err := j.inboundService.GetAllInbounds()
	if err != nil {
		logger.Warning("Failed to get inbounds:", err)
		return
	}

	allClients := map[string]*model.Client{}  // email -> client
	inboundMap := map[string]*model.Inbound{} // tag -> inbound
	for _, ib := range inbounds {
		inboundMap[ib.Tag] = ib
		clients, _ := j.inboundService.GetClients(ib)
		for i := range clients {
			allClients[clients[i].Email] = &clients[i]
		}
	}

	// --- Prepare batch operations ---
	autoCreate := mustGetBool(j.settingService.GetLdapAutoCreate)
	defGB := mustGetInt(j.settingService.GetLdapDefaultTotalGB)
	defExpiryDays := mustGetInt(j.settingService.GetLdapDefaultExpiryDays)
	defLimitIP := mustGetInt(j.settingService.GetLdapDefaultLimitIP)

	// An email is unique across inbounds: a new client goes into one inbound only,
	// and each existing one is switched once, however many tags are configured.
	var target *model.Inbound
	for _, tag := range inboundTags {
		if target = inboundMap[tag]; target != nil {
			break
		}
	}
	toCreate, toEnable, toDisable := planLdapSync(flags, allClients)

	// --- Execute batch create ---
	if autoCreate && target != nil && len(toCreate) > 0 {
		newClients := make([]model.Client, 0, len(toCreate))
		for _, email := range toCreate {
			newClients = append(newClients, j.buildClient(target, email, defGB, defExpiryDays, defLimitIP))
		}
		payload := &model.Inbound{Id: target.Id}
		payload.Settings = j.clientsToJSON(newClients)
		if _, err := j.inboundService.AddInboundClient(payload); err != nil {
			logger.Warningf("Failed to add clients for tag %s: %v", target.Tag, err)
		} else {
			logger.Infof("LDAP auto-create: %d clients for %s", len(newClients), target.Tag)
			j.xrayService.SetToNeedRestart()
		}
	}

	// --- Execute enable/disable batch ---
	j.batchSetEnable(toEnable, true)
	j.batchSetEnable(toDisable, false)

	// --- Auto delete clients not in LDAP ---
	autoDelete := mustGetBool(j.settingService.GetLdapAutoDelete)
	if autoDelete {
		ldapEmailSet := map[string]struct{}{}
		for e := range flags {
			ldapEmailSet[e] = struct{}{}
		}
		for _, tag := range inboundTags {
			j.deleteClientsNotInLDAP(tag, ldapEmailSet)
		}
	}
}

func splitCsv(s string) []string {
	if s == "" {
		return DefaultTruthyValues
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		v := strings.TrimSpace(p)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// planLdapSync sorts the directory's users into clients to create, switch on and switch off.
func planLdapSync(flags map[string]bool, clients map[string]*model.Client) (create, enable, disable []string) {
	for email, allowed := range flags {
		client := clients[email]
		switch {
		case client == nil:
			if allowed {
				create = append(create, email)
			}
		case allowed && !client.Enable:
			enable = append(enable, email)
		case !allowed && client.Enable:
			disable = append(disable, email)
		}
	}
	return create, enable, disable
}

// buildClient creates a new client for auto-create
func (j *LdapSyncJob) buildClient(ib *model.Inbound, email string, defGB, defExpiryDays, defLimitIP int) model.Client {
	c := model.Client{
		Email:   email,
		Enable:  true,
		LimitIP: defLimitIP,
		TotalGB: int64(defGB) << 30, // stored in bytes
	}
	if defExpiryDays > 0 {
		c.ExpiryTime = time.Now().Add(time.Duration(defExpiryDays) * 24 * time.Hour).UnixMilli()
	}
	switch ib.Protocol {
	case model.Trojan, model.Shadowsocks:
		c.Password = uuid.NewString()
	default:
		c.ID = uuid.NewString()
	}
	return c
}

// isDepleted says whether the client has run out of traffic or time.
func (j *LdapSyncJob) isDepleted(email string) bool {
	traffic, err := j.inboundService.GetClientTrafficByEmail(email)
	if err != nil || traffic == nil {
		return false
	}
	return depleted(traffic.Up+traffic.Down, traffic.Total, traffic.ExpiryTime, time.Now().UnixMilli())
}

func depleted(used, total, expiry, now int64) bool {
	return total > 0 && used >= total || expiry > 0 && expiry <= now
}

// batchSetEnable enables/disables the listed clients and restarts the core once
func (j *LdapSyncJob) batchSetEnable(emails []string, enable bool) {
	changed := 0
	for _, email := range emails {
		if enable && j.isDepleted(email) {
			continue // switched off by its quota or expiry, not by us
		}
		// adding them again (as before) is refused as a duplicate, so switch each one
		ok, _, err := j.inboundService.SetClientEnableByEmail(email, enable)
		if err != nil {
			logger.Warningf("LDAP: set enable=%v for %s: %v", enable, email, err)
		} else if ok {
			changed++
		}
	}
	if changed > 0 {
		logger.Infof("Batch set enable=%v for %d clients", enable, changed)
		j.xrayService.SetToNeedRestart()
	}
}

// deleteClientsNotInLDAP deletes clients not in LDAP using batches and a single restart
func (j *LdapSyncJob) deleteClientsNotInLDAP(inboundTag string, ldapEmails map[string]struct{}) {
	if len(ldapEmails) == 0 { // a wrong filter or an empty answer must not wipe the inbound
		logger.Warning("LDAP returned no users; not deleting any client of", inboundTag)
		return
	}
	inbounds, err := j.inboundService.GetAllInbounds()
	if err != nil {
		logger.Warning("Failed to get inbounds for deletion:", err)
		return
	}

	batchSize := 50 //  clients in 1 batch
	restartNeeded := false

	for _, ib := range inbounds {
		if ib.Tag != inboundTag {
			continue
		}
		clients, err := j.inboundService.GetClients(ib)
		if err != nil {
			logger.Warningf("Failed to get clients for inbound %s: %v", ib.Tag, err)
			continue
		}

		// Collect clients for deletion
		toDelete := []model.Client{}
		for _, c := range clients {
			if _, ok := ldapEmails[c.Email]; !ok {
				toDelete = append(toDelete, c)
			}
		}

		if len(toDelete) == 0 {
			continue
		}

		// Delete in batches
		for i := 0; i < len(toDelete); i += batchSize {
			end := min(i+batchSize, len(toDelete))
			batch := toDelete[i:end]

			for _, c := range batch {
				var clientKey string
				switch ib.Protocol {
				case model.Trojan:
					clientKey = c.Password
				case model.Shadowsocks:
					clientKey = c.Email
				default: // vless/vmess
					clientKey = c.ID
				}

				if _, err := j.inboundService.DelInboundClient(ib.Id, clientKey); err != nil {
					logger.Warningf("Failed to delete client %s from inbound id=%d(tag=%s): %v",
						c.Email, ib.Id, ib.Tag, err)
				} else {
					logger.Infof("Deleted client %s from inbound id=%d(tag=%s)",
						c.Email, ib.Id, ib.Tag)
					// do not restart here
					restartNeeded = true
				}
			}
		}
	}

	// One time after all batches
	if restartNeeded {
		j.xrayService.SetToNeedRestart()
		logger.Info("Xray restart scheduled after batch deletion")
	}
}

// clientsToJSON serializes an array of clients to JSON
func (j *LdapSyncJob) clientsToJSON(clients []model.Client) string {
	b := strings.Builder{}
	b.WriteString("{\"clients\":[")
	for i, c := range clients {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(j.clientToJSON(c))
	}
	b.WriteString("]}")
	return b.String()
}

// clientToJSON serializes minimal client fields to JSON object string without extra deps
func (j *LdapSyncJob) clientToJSON(c model.Client) string {
	// construct minimal JSON manually to avoid importing json for simple case
	b := strings.Builder{}
	b.WriteString("{")
	if c.ID != "" {
		b.WriteString("\"id\":\"")
		b.WriteString(c.ID)
		b.WriteString("\",")
	}
	if c.Password != "" {
		b.WriteString("\"password\":\"")
		b.WriteString(c.Password)
		b.WriteString("\",")
	}
	b.WriteString("\"email\":\"")
	b.WriteString(c.Email)
	b.WriteString("\",")
	b.WriteString("\"enable\":")
	if c.Enable {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	b.WriteString(",")
	b.WriteString("\"limitIp\":")
	b.WriteString(strconv.Itoa(c.LimitIP))
	b.WriteString(",")
	b.WriteString("\"totalGB\":")
	b.WriteString(strconv.FormatInt(c.TotalGB, 10))
	if c.ExpiryTime > 0 {
		b.WriteString(",\"expiryTime\":")
		b.WriteString(strconv.FormatInt(c.ExpiryTime, 10))
	}
	b.WriteString("}")
	return b.String()
}

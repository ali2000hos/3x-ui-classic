package job

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgkern"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm"
)

// IPWithTimestamp tracks an IP address with its last seen timestamp
type IPWithTimestamp struct {
	IP        string `json:"ip"`
	Timestamp int64  `json:"timestamp"`
}

// CheckClientIpJob limits client IP addresses. It reads them from the core's online
// statistics, and from the access log when the core does not give them.
type CheckClientIpJob struct {
	lastClear     int64
	monitorOnly   bool // retain observed addresses when no active jail is available
	disAllowedIps []string
	xrayService   service.XrayService
	banned        map[string]int64 // email and address -> the connection time it was banned for
	allowlist     []netip.Prefix   // never counted towards a limit, never banned
}

var job *CheckClientIpJob

const defaultXrayAPIPort = 62789

// ipStaleAfterSeconds controls how long a client IP kept in the
// per-client tracking table (model.InboundClientIps.Ips) is considered
// still "active" before it's evicted during the next scan.
//
// Without this eviction, an IP that connected once and then went away
// keeps sitting in the table with its old timestamp. Because the
// excess-IP selector sorts ascending ("oldest wins, newest loses") to
// protect the original/current connections, that stale entry keeps
// occupying a slot and the IP that is *actually* currently using the
// config gets classified as "new excess" and banned by fail2ban on
// every single run — producing the continuous ban loop from #4077.
//
// 30 minutes is chosen so an actively-streaming client (where xray
// emits a fresh `accepted` log line whenever it opens a new TCP) will
// always refresh its timestamp well within the window, but a client
// that has really stopped using the config will drop out of the table
// in a bounded time and free its slot.
const ipStaleAfterSeconds = int64(30 * 60)

// NewCheckClientIpJob creates a new client IP monitoring job instance.
func NewCheckClientIpJob() *CheckClientIpJob {
	job = new(CheckClientIpJob)
	return job
}

func (j *CheckClientIpJob) Run() {
	if j.lastClear == 0 {
		j.lastClear = time.Now().Unix()
	}

	shouldClearAccessLog := false
	iplimitActive := j.hasLimitIp()
	// without a limit there is nothing to ban, so do not start fail2ban-client every 10 s
	f2bInstalled := iplimitActive && j.checkFail2BanInstalled()
	enforce := iplimitActive && (runtime.GOOS == "windows" || f2bInstalled)
	if iplimitActive && !enforce {
		logger.Warning("[LimitIP] 3x-ipl jail unavailable; configured limits are preserved, monitoring only.")
	}

	// without any limit the core's live connections are still recorded, for the IP list
	j.monitorOnly = !enforce
	fromCore := j.processOnline()
	isAccessLogAvailable := j.checkAccessLogAvailable(enforce && !fromCore)
	if isAccessLogAvailable && !fromCore {
		shouldClearAccessLog = j.processLogFile()
	}

	if shouldClearAccessLog || (isAccessLogAvailable && time.Now().Unix()-j.lastClear > 3600) {
		j.clearAccessLog()
	}
}

// processOnline limits by the live connections the core reports; false means the
// access log has to be used.
func (j *CheckClientIpJob) processOnline() bool {
	observed, err := j.xrayService.OnlineClientIPs()
	// MTProto clients connect to their sidecar, which reports their addresses
	merged := mtproto.Default.ClientIPs()
	maps.Copy(merged, amneziawgkern.GetCollector().ClientIPs())
	maps.Copy(merged, observed) // emails are unique across inbounds
	j.processObserved(merged, true)
	if err != nil {
		logger.Debug("[LimitIP] online IPs are not available:", err)
	}
	return err == nil
}

func (j *CheckClientIpJob) clearAccessLog() {
	logAccessP, err := os.OpenFile(xray.GetAccessPersistentLogPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		j.checkError(err)
		return
	}
	defer logAccessP.Close()

	accessLogPath, err := xray.GetAccessLogPath()
	if err != nil {
		j.checkError(err)
		return
	}

	file, err := os.Open(accessLogPath)
	if err != nil {
		j.checkError(err)
		return
	}
	defer file.Close()

	_, err = io.Copy(logAccessP, file)
	if err != nil {
		j.checkError(err)
		return
	}

	err = os.Truncate(accessLogPath, 0)
	if err != nil {
		j.checkError(err)
		return
	}

	j.lastClear = time.Now().Unix()
}

// hasLimitIp asks the database instead of parsing every inbound's settings every 10 s.
func (j *CheckClientIpJob) hasLimitIp() bool {
	var found int
	err := database.GetDB().Raw("SELECT 1 FROM inbounds, JSON_EACH(CASE WHEN JSON_VALID(inbounds.settings) THEN inbounds.settings ELSE '{}' END, '$.clients') AS client " +
		"WHERE CASE WHEN client.type = 'object' THEN JSON_EXTRACT(client.value, '$.limitIp') END > 0 LIMIT 1").Scan(&found).Error
	return err == nil && found == 1
}

func (j *CheckClientIpJob) processLogFile() bool {

	ipRegex := regexp.MustCompile(`from (?:tcp:|udp:)?\[?([0-9a-fA-F\.:]+)\]?:\d+ accepted`)
	emailRegex := regexp.MustCompile(`email: (.+)$`)
	timestampRegex := regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})`)

	accessLogPath, _ := xray.GetAccessLogPath()
	file, err := os.Open(accessLogPath)
	if err != nil {
		j.checkError(err)
		return false
	}
	defer file.Close()

	// Track IPs with their last seen timestamp
	inboundClientIps := make(map[string]map[string]int64, 100)

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()

		ipMatches := ipRegex.FindStringSubmatch(line)
		if len(ipMatches) < 2 {
			continue
		}

		ip := ipMatches[1]

		if ip == "127.0.0.1" || ip == "::1" {
			continue
		}

		emailMatches := emailRegex.FindStringSubmatch(line)
		if len(emailMatches) < 2 {
			continue
		}
		email, _ := destination.Split(emailMatches[1])

		// Extract timestamp from log line
		var timestamp int64
		timestampMatches := timestampRegex.FindStringSubmatch(line)
		if len(timestampMatches) >= 2 {
			t, err := time.ParseInLocation("2006/01/02 15:04:05", timestampMatches[1], time.Local)
			if err == nil {
				timestamp = t.Unix()
			} else {
				timestamp = time.Now().Unix()
			}
		} else {
			timestamp = time.Now().Unix()
		}

		if _, exists := inboundClientIps[email]; !exists {
			inboundClientIps[email] = make(map[string]int64)
		}
		// Update timestamp - keep the latest
		if existingTime, ok := inboundClientIps[email][ip]; !ok || timestamp > existingTime {
			inboundClientIps[email][ip] = timestamp
		}
	}
	if err := scanner.Err(); err != nil {
		j.checkError(err)
	}

	return j.processObserved(inboundClientIps, false)
}

// ipOwner is the inbound that holds a client, with all of its clients.
type ipOwner struct {
	inbound *model.Inbound
	client  model.Client
	clients []model.Client
}

// clientsByEmail reads the inbounds once per scan; a lookup per email parsed
// the same settings again for every online client.
func (j *CheckClientIpJob) clientsByEmail() (map[string]ipOwner, error) {
	var inbounds []*model.Inbound
	if err := database.GetDB().Order("id").Find(&inbounds).Error; err != nil {
		return nil, err
	}
	owners := make(map[string]ipOwner)
	for _, inbound := range inbounds {
		settings := map[string][]model.Client{}
		json.Unmarshal([]byte(inbound.Settings), &settings)
		clients := settings["clients"]
		for _, client := range clients {
			if _, taken := owners[client.Email]; !taken {
				owners[client.Email] = ipOwner{inbound: inbound, client: client, clients: clients}
			}
		}
	}
	return owners, nil
}

// ipBan is what a scan still has to do once its database changes are committed.
type ipBan struct {
	owner ipOwner
	ips   []IPWithTimestamp
}

// processObserved records one scan (email -> ip -> last seen) and bans what is over a limit.
// live marks open connections: they count however long ago they were opened.
func (j *CheckClientIpJob) processObserved(observed map[string]map[string]int64, live bool) bool {
	j.disAllowedIps = []string{}
	if len(observed) == 0 {
		return false
	}
	owners, err := j.clientsByEmail()
	if err != nil {
		j.checkError(err)
		return false
	}
	emails := make([]string, 0, len(observed))
	for email := range observed {
		if _, known := owners[email]; known { // a renamed or deleted client may still be in the log
			emails = append(emails, email)
		}
	}
	sort.Strings(emails)
	// a list that cannot be read is empty, which limits as if there were none
	raw, err := (&service.SettingService{}).GetIpLimitAllowlist()
	if err != nil {
		logger.Warning("[LimitIP] could not read the allowlist:", err)
	}
	j.allowlist, _ = entity.ParseIPList(raw) // validated on save
	if live && !j.monitorOnly {
		observed = j.withoutBanned(observed)
	}

	var bans []ipBan
	err = database.GetDB().Transaction(func(tx *gorm.DB) error {
		rows := make(map[string]*model.InboundClientIps, len(emails))
		for chunk := range slices.Chunk(emails, 500) { // SQLite's bind limit
			var page []*model.InboundClientIps
			if err := tx.Where("client_email IN ?", chunk).Find(&page).Error; err != nil {
				return err
			}
			for _, row := range page {
				rows[row.ClientEmail] = row
			}
		}
		for _, email := range emails {
			ipsWithTime := make([]IPWithTimestamp, 0, len(observed[email]))
			for ip, timestamp := range observed[email] {
				ipsWithTime = append(ipsWithTime, IPWithTimestamp{IP: ip, Timestamp: timestamp})
			}
			row := rows[email]
			if row == nil {
				if err := tx.Create(&model.InboundClientIps{ClientEmail: email, Ips: encodeClientIps(ipsWithTime)}).Error; err != nil {
					return err
				}
				continue
			}
			banned, err := j.updateInboundClientIps(tx, row, owners[email], ipsWithTime, live)
			if err != nil {
				return err
			}
			if len(banned) > 0 {
				bans = append(bans, ipBan{owner: owners[email], ips: banned})
			}
		}
		return nil
	})
	if err != nil {
		logger.Error("failed to save inboundClientIps:", err)
		return false
	}
	if len(bans) == 0 {
		return false
	}
	if live { // only now: a failed save must leave them to be banned by the next scan
		j.rememberBans(bans)
	}
	j.applyBans(bans)
	return true
}

// withoutBanned leaves out connections already banned: one stays in the core's list
// until it times out, and must neither be banned again on every scan nor push a
// newer connection of the same client over the limit. Bans that left the list are forgotten.
func (j *CheckClientIpJob) withoutBanned(observed map[string]map[string]int64) map[string]map[string]int64 {
	still := map[string]int64{}
	out := make(map[string]map[string]int64, len(observed))
	for email, ips := range observed {
		out[email] = make(map[string]int64, len(ips))
		for ip, at := range ips {
			key := email + " " + ip
			if banned, was := j.banned[key]; was && banned == at {
				still[key] = at
				continue
			}
			out[email][ip] = at
		}
	}
	j.banned = still
	return out
}

func (j *CheckClientIpJob) rememberBans(bans []ipBan) {
	if j.banned == nil {
		j.banned = map[string]int64{}
	}
	for _, ban := range bans {
		for _, ip := range ban.ips {
			j.banned[ban.owner.client.Email+" "+ip.IP] = ip.Timestamp
		}
	}
}

// applyBans writes the fail2ban lines and drops the banned clients' connections,
// outside the database transaction: the Xray API calls can be slow.
func (j *CheckClientIpJob) applyBans(bans []ipBan) {
	logIpFile, err := os.OpenFile(xray.GetIPLimitLogPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		logger.Errorf("failed to open IP limit log file: %s", err)
		return
	}
	defer logIpFile.Close()
	banLog := log.New(logIpFile, "", log.LstdFlags)

	for _, ban := range bans {
		email := ban.owner.client.Email
		// log format is load-bearing: x-ui.sh create_iplimit_jails builds
		// filter.d/3x-ipl.conf with
		//   failregex = \[LIMIT_IP\]\s*Email\s*=\s*<F-USER>.+</F-USER>\s*\|\|\s*Disconnecting OLD IP\s*=\s*<ADDR>\s*\|\|\s*Timestamp\s*=\s*\d+
		// don't change the wording.
		for _, ipTime := range ban.ips {
			j.disAllowedIps = append(j.disAllowedIps, ipTime.IP)
			banLog.Printf("[LIMIT_IP] Email = %s || Disconnecting OLD IP = %s || Timestamp = %d", email, ipTime.IP, ipTime.Timestamp)
		}
		// force xray to drop existing connections from banned ips
		if ban.owner.inbound.Protocol != model.MTProto { // nothing of it is in the core
			j.disconnectClientTemporarily(ban.owner.inbound, email, ban.owner.clients)
		}
		logger.Infof("[LIMIT_IP] Client %s: queued %d new IPs for fail2ban", email, len(ban.ips))
	}
}

// mergeClientIps combines the persisted (old) and freshly observed (new)
// IP-with-timestamp lists for a single client into a map. An entry is
// dropped if its last-seen timestamp is older than staleCutoff.
//
// Extracted as a helper so updateInboundClientIps can stay DB-oriented
// and the merge policy can be exercised by a unit test.
func mergeClientIps(old, new []IPWithTimestamp, staleCutoff int64) map[string]int64 {
	ipMap := make(map[string]int64, len(old)+len(new))
	for _, ipTime := range old {
		if ipTime.Timestamp < staleCutoff {
			continue
		}
		ipMap[ipTime.IP] = ipTime.Timestamp
	}
	for _, ipTime := range new {
		if ipTime.Timestamp < staleCutoff {
			continue
		}
		if existingTime, ok := ipMap[ipTime.IP]; !ok || ipTime.Timestamp > existingTime {
			ipMap[ipTime.IP] = ipTime.Timestamp
		}
	}
	return ipMap
}

// partitionLiveIps splits the merged ip map into live (seen in the
// current scan) and historical (only in the db blob, still inside the
// staleness window).
//
// only live ips count toward the per-client limit. historical ones stay
// in the db so the panel keeps showing them, but they must not take a
// protected slot. the 30min cutoff alone isn't tight enough: an ip that
// stopped connecting a few minutes ago still looks fresh to
// mergeClientIps, and since the over-limit picker sorts ascending and
// keeps the oldest, those idle entries used to win the slot while the
// ip actually connecting got classified as excess and sent to fail2ban
// every tick. see #4077 / #4091.
//
// live is sorted ascending so the "protect original, ban newcomer"
// rule still holds when several ips are really connecting at once.
func partitionLiveIps(ipMap map[string]int64, observedThisScan map[string]bool) (live, historical []IPWithTimestamp) {
	live = make([]IPWithTimestamp, 0, len(observedThisScan))
	historical = make([]IPWithTimestamp, 0, len(ipMap))
	for ip, ts := range ipMap {
		entry := IPWithTimestamp{IP: ip, Timestamp: ts}
		if observedThisScan[ip] {
			live = append(live, entry)
		} else {
			historical = append(historical, entry)
		}
	}
	sort.Slice(live, func(i, j int) bool { return live[i].Timestamp < live[j].Timestamp })
	sort.Slice(historical, func(i, j int) bool { return historical[i].Timestamp < historical[j].Timestamp })
	return live, historical
}

func (j *CheckClientIpJob) checkFail2BanInstalled() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, "fail2ban-client", "status", "3x-ipl").Run()
	return err == nil
}

func (j *CheckClientIpJob) checkAccessLogAvailable(iplimitActive bool) bool {
	accessLogPath, err := xray.GetAccessLogPath()
	if err != nil {
		return false
	}

	if accessLogPath == "none" || accessLogPath == "" {
		if iplimitActive {
			logger.Warning("[LimitIP] Access log path is not set, Please configure the access log path in Xray configs.")
		}
		return false
	}

	return true
}

func (j *CheckClientIpJob) checkError(e error) {
	if e != nil {
		logger.Warning("client ip job err:", e)
	}
}

// updateInboundClientIps merges one client's observed IPs into its row and returns
// the ones over the limit.
func (j *CheckClientIpJob) updateInboundClientIps(tx *gorm.DB, row *model.InboundClientIps, owner ipOwner, newIpsWithTime []IPWithTimestamp, live bool) ([]IPWithTimestamp, error) {
	limitIp := owner.client.LimitIP
	if j.monitorOnly || limitIp <= 0 || !owner.inbound.Enable {
		// No limit or inbound disabled, just update and return
		return nil, saveClientIps(tx, row, newIpsWithTime)
	}

	// Parse old IPs from database
	var oldIpsWithTime []IPWithTimestamp
	if row.Ips != "" {
		json.Unmarshal([]byte(row.Ips), &oldIpsWithTime)
	}

	// Merge old and new IPs, evicting entries that haven't been
	// re-observed in a while. See mergeClientIps / #4077 for why.
	cutoff := time.Now().Unix() - ipStaleAfterSeconds
	ipMap := mergeClientIps(oldIpsWithTime, newIpsWithTime, cutoff)
	if live { // an open connection is in use, whenever it was opened
		for _, ipTime := range newIpsWithTime {
			ipMap[ipTime.IP] = ipTime.Timestamp
		}
	}

	// only ips seen in this scan count toward the limit. see
	// partitionLiveIps.
	observedThisScan := make(map[string]bool, len(newIpsWithTime))
	for _, ipTime := range newIpsWithTime {
		observedThisScan[ipTime.IP] = true
	}
	liveIps, historicalIps := partitionLiveIps(ipMap, observedThisScan)

	// historical db-only ips are excluded from this count on purpose.
	// protect the oldest live ip, ban newcomers.
	liveIps, exemptIps := splitAllowedIps(liveIps, j.allowlist)
	var banned []IPWithTimestamp
	if len(liveIps) > limitIp {
		// capped, so the append below cannot overwrite the banned ones
		liveIps, banned = liveIps[:limitIp:limitIp], liveIps[limitIp:]
	}
	liveIps = append(liveIps, exemptIps...)

	// keep kept-live + historical in the blob so the panel keeps showing
	// recently seen ips. banned live ips are already in the fail2ban log
	// and will reappear in the next scan if they reconnect.
	dbIps := make([]IPWithTimestamp, 0, len(liveIps)+len(historicalIps))
	dbIps = append(dbIps, liveIps...)
	dbIps = append(dbIps, historicalIps...)
	return banned, saveClientIps(tx, row, dbIps)
}

// splitAllowedIps separates the addresses the limit applies to from the allowed
// ones, keeping the order of both.
func splitAllowedIps(ips []IPWithTimestamp, allowed []netip.Prefix) (limited, exempt []IPWithTimestamp) {
	for _, ipTime := range ips {
		addr, err := netip.ParseAddr(ipTime.IP)
		if err == nil && slices.ContainsFunc(allowed, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) }) {
			exempt = append(exempt, ipTime)
		} else {
			limited = append(limited, ipTime)
		}
	}
	return limited, exempt
}

// encodeClientIps orders the list by time and address, so the same observations
// always give the same text.
func encodeClientIps(ips []IPWithTimestamp) string {
	sort.Slice(ips, func(i, j int) bool {
		if ips[i].Timestamp != ips[j].Timestamp {
			return ips[i].Timestamp < ips[j].Timestamp
		}
		return ips[i].IP < ips[j].IP
	})
	text, _ := json.Marshal(ips)
	return string(text)
}

// saveClientIps writes the row only when the list changed.
func saveClientIps(tx *gorm.DB, row *model.InboundClientIps, ips []IPWithTimestamp) error {
	text := encodeClientIps(ips)
	if row.Ips == text {
		return nil
	}
	row.Ips = text
	return tx.Save(row).Error
}

// disconnectClientTemporarily removes and re-adds a client to force disconnect banned connections
func (j *CheckClientIpJob) disconnectClientTemporarily(inbound *model.Inbound, clientEmail string, clients []model.Client) {
	var xrayAPI xray.XrayAPI
	apiPort := j.resolveXrayAPIPort()

	err := xrayAPI.Init(apiPort)
	if err != nil {
		logger.Warningf("[LIMIT_IP] Failed to init Xray API for disconnection: %v", err)
		return
	}
	defer xrayAPI.Close()

	// Find the client config
	var clientConfig map[string]any
	for _, client := range clients {
		if client.Email == clientEmail {
			// Convert client to map for API
			clientBytes, _ := json.Marshal(client)
			json.Unmarshal(clientBytes, &clientConfig)
			break
		}
	}

	if clientConfig == nil {
		return
	}

	// a disabled client must not be re-added below
	if clientConfig["enable"] == false {
		return
	}

	// Removing a tunnel client would cut every user going through the tunnel.
	if _, ok := clientConfig["reverse"].(map[string]any); ok {
		logger.Warningf("[LIMIT_IP] Not disconnecting %s: it carries a reverse tunnel", clientEmail)
		return
	}

	// Only perform remove/re-add for protocols supported by XrayAPI.AddUser
	protocol := string(inbound.Protocol)
	switch protocol {
	case "vmess", "vless", "trojan", "shadowsocks", "hysteria", "hysteria2":
		// supported protocols, continue
	default:
		logger.Warningf("[LIMIT_IP] Temporary disconnect is not supported for protocol %s on inbound %s", protocol, inbound.Tag)
		return
	}

	// For Shadowsocks, ensure the required "cipher" field is present by
	// reading it from the inbound settings (e.g., settings["method"]).
	if string(inbound.Protocol) == "shadowsocks" {
		var inboundSettings map[string]any
		if err := json.Unmarshal([]byte(inbound.Settings), &inboundSettings); err != nil {
			logger.Warningf("[LIMIT_IP] Failed to parse inbound settings for shadowsocks cipher: %v", err)
		} else {
			if method, ok := inboundSettings["method"].(string); ok && method != "" {
				clientConfig["cipher"] = method
			}
		}
	}

	// Remove user to disconnect all connections
	err = xrayAPI.RemoveUser(inbound.Tag, clientEmail)
	if err != nil {
		logger.Warningf("[LIMIT_IP] Failed to remove user %s: %v", clientEmail, err)
		return
	}

	// Wait a moment for disconnection to take effect
	time.Sleep(100 * time.Millisecond)

	// the client may have been disabled, removed or given new credentials meanwhile
	var current model.Inbound
	if err := database.GetDB().Preload("ClientStats").First(&current, inbound.Id).Error; err != nil || !current.Enable ||
		slices.ContainsFunc(current.ClientStats, func(c xray.ClientTraffic) bool { return c.Email == clientEmail && !c.Enable }) {
		return
	}
	latest, err := (&service.InboundService{}).GetClients(&current)
	i := slices.IndexFunc(latest, func(c model.Client) bool { return c.Email == clientEmail })
	if err != nil || i < 0 || !latest[i].Enable {
		return
	}
	cipher := clientConfig["cipher"]
	raw, _ := json.Marshal(latest[i])
	clientConfig = map[string]any{}
	json.Unmarshal(raw, &clientConfig)
	if cipher != nil {
		clientConfig["cipher"] = cipher
	}

	// Re-add user to allow new connections
	err = xrayAPI.AddUser(protocol, inbound.Tag, clientConfig)
	if err != nil {
		logger.Warningf("[LIMIT_IP] Failed to re-add user %s: %v", clientEmail, err)
	}
}

// resolveXrayAPIPort returns the API inbound port from running config, then template config, then default.
func (j *CheckClientIpJob) resolveXrayAPIPort() int {
	var configErr error
	var templateErr error

	if port, err := getAPIPortFromConfigPath(xray.GetConfigPath()); err == nil {
		return port
	} else {
		configErr = err
	}

	db := database.GetDB()
	var template model.Setting
	if err := db.Where("key = ?", "xrayTemplateConfig").First(&template).Error; err == nil {
		if port, parseErr := getAPIPortFromConfigData([]byte(template.Value)); parseErr == nil {
			return port
		} else {
			templateErr = parseErr
		}
	} else {
		templateErr = err
	}

	logger.Warningf(
		"[LIMIT_IP] Could not determine Xray API port from config or template; falling back to default port %d (config error: %v, template error: %v)",
		defaultXrayAPIPort,
		configErr,
		templateErr,
	)

	return defaultXrayAPIPort
}

func getAPIPortFromConfigPath(configPath string) (int, error) {
	configData, err := os.ReadFile(configPath)
	if err != nil {
		return 0, err
	}

	return getAPIPortFromConfigData(configData)
}

func getAPIPortFromConfigData(configData []byte) (int, error) {
	xrayConfig := &xray.Config{}
	if err := json.Unmarshal(configData, xrayConfig); err != nil {
		return 0, err
	}

	for _, inboundConfig := range xrayConfig.InboundConfigs {
		if inboundConfig.Tag == "api" && inboundConfig.Port > 0 {
			return inboundConfig.Port, nil
		}
	}

	return 0, errors.New("api inbound port not found")
}

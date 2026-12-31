package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/tuic"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"gorm.io/gorm"
)

var policyLock sync.Mutex

type AccountCommand struct {
	Action                    string
	ID                        int
	Name, Protocols           string
	Enabled                   bool
	Quota, Expiry             int64
	SessionLimit, DeviceLimit int
	Members                   []int
}
type AccountClient struct {
	TrafficID, InboundID int
	Email                string
	Protocol             model.Protocol
	AllTime, Used        int64
	Held, Enabled        bool
}
type accountView struct {
	model.AccountPolicy
	Clients []AccountClient
	Events  []model.AccountEvent
}

// accountUser is a client as its inbound's settings have it.
type accountUser struct {
	Email, SubID string
	Enable       bool
	Reverse      any
	index        int
}

// accountStore reads what a policy needs. The write transaction starts with the first
// change, so a pass with nothing to do never takes the database's write lock.
type accountStore struct {
	db    *gorm.DB
	begun bool                            // db is a transaction
	users map[int]map[string]*accountUser // by inbound, read at most once
}

func (s *accountStore) write() *gorm.DB {
	if !s.begun {
		s.db, s.begun = s.db.Begin(), true
	}
	return s.db
}

// attempt undoes what run wrote if it fails, so one broken account does not hold up the rest.
func (s *accountStore) attempt(run func() error) error {
	saved := s.begun
	if saved {
		if err := s.db.SavePoint("account").Error; err != nil {
			return err
		}
	}
	err := run()
	if err != nil && s.begun {
		clear(s.users) // they hold what is undone here
		if !saved || s.db.RollbackTo("account").Error != nil {
			s.db.Rollback()
			s.db, s.begun = database.GetDB(), false
		}
	}
	return err
}

func (s *accountStore) records(owner int, ids []int) (map[int]AccountClient, error) {
	var rows []AccountClient
	err := s.db.Raw(`SELECT t.id AS traffic_id,t.inbound_id,t.email,t.all_time,i.protocol
 FROM client_traffics t JOIN inbounds i ON i.id=t.inbound_id WHERE i.user_id=? AND t.id IN ?`, owner, ids).Scan(&rows).Error
	found := make(map[int]AccountClient, len(rows))
	for _, r := range rows {
		found[r.TrafficID] = r
	}
	return found, err
}

// user is nil when the inbound's settings do not have the client.
func (s *accountStore) user(r AccountClient) (*accountUser, error) {
	users, read := s.users[r.InboundID]
	if !read {
		var text string
		if err := s.db.Model(&model.Inbound{}).Select("settings").Where("id=?", r.InboundID).Scan(&text).Error; err != nil {
			return nil, err
		}
		var settings struct{ Clients []*accountUser }
		// like GetClients: one field of a wrong type must not hide the other clients
		_ = json.Unmarshal([]byte(text), &settings)
		users = make(map[string]*accountUser, len(settings.Clients))
		for i, u := range settings.Clients {
			if u != nil && users[u.Email] == nil {
				u.index = i
				users[u.Email] = u
			}
		}
		s.users[r.InboundID] = users
	}
	return users[r.Email], nil
}

func accountEvent(tx *gorm.DB, p model.AccountPolicy, event string) error {
	if err := tx.Create(&model.AccountEvent{AccountID: p.ID, At: time.Now().UnixMilli(), Used: p.Used, Event: event}).Error; err != nil {
		return err
	}
	return tx.Exec("DELETE FROM account_events WHERE account_id=? AND id NOT IN (SELECT id FROM account_events WHERE account_id=? ORDER BY id DESC LIMIT 100)", p.ID, p.ID).Error
}
func accountSessions(r AccountClient) int {
	switch r.Protocol {
	case model.TUIC:
		rows, _ := tuic.GetManager().Sessions(r.InboundID, false)
		n := 0
		for _, row := range rows {
			if row.Email == r.Email {
				n++
			}
		}
		return n
	case model.MTProto:
		return mtproto.Default.Counts(r.InboundID)[r.Email]
	case model.TrustTunnel:
		return trustCounts(r.InboundID)[r.Email]
	}
	return 0
}

// Apply policy changes atomically to the client JSON. Restore only clients this
// account paused. Independent client traffic, expiry and disabled flags survive.
// A reverse tunnel is never paused, it would drop for everyone behind it.
func accountGate(s *accountStore, r AccountClient, m *model.AccountMember, hold bool) (bool, error) {
	if !hold && !m.Held {
		return false, nil
	}
	u, err := s.user(r)
	if err != nil {
		return false, err
	}
	if u == nil || u.Enable != hold || hold && u.Reverse != nil {
		m.Held = m.Held && hold
		return false, nil
	}
	flag := "true"
	if hold {
		flag = "false"
	}
	path := fmt.Sprintf("$.clients[%d]", u.index)
	result := s.write().Model(&model.Inbound{}).Where("id=? AND json_extract(settings,?)=?", r.InboundID, path+".email", r.Email).
		UpdateColumn("settings", gorm.Expr("json_set(settings,?,json(?))", path+".enable", flag))
	if result.Error != nil {
		return false, result.Error
	}
	if result.RowsAffected != 1 {
		return false, errors.New("inbound changed during policy update")
	}
	if !hold { // its own limit may have switched it off while it was paused, and was raised since
		now := time.Now().UnixMilli()
		err := s.write().Exec("UPDATE client_traffics SET enable=1 WHERE id=? AND (total<=0 OR up+down<total) AND (expiry_time<=0 OR expiry_time>?)", r.TrafficID, now).Error
		if err != nil {
			return false, err
		}
	}
	u.Enable = !hold
	m.Held = hold
	return true, nil
}

type accountChanges struct {
	sing, xray, managed, telegram bool
	live                          []AccountClient
}

func (a *accountChanges) mark(c AccountClient, held bool) {
	switch c.Protocol {
	case model.SingBox:
		a.sing = true
	case model.Mieru, model.TrustTunnel:
		a.managed = true
	case model.MTProto:
		a.telegram = true
	default:
		if selectiveXray(c.Protocol) {
			c.Held = held
			a.live = append(a.live, c)
		} else {
			a.xray = true
		}
	}
}

func (a accountChanges) apply() {
	if a.managed {
		ReconcileTrust()
	}
	if a.sing {
		ReconcileSing()
	}
	if a.telegram {
		ReconcileMTProto()
	}
	if len(a.live) > 0 && !a.applyLive() {
		a.xray = true
	}
	if a.xray {
		(&XrayService{}).SetToNeedRestart()
	} else if len(a.live) > 0 {
		go (&XrayService{}).RecordLiveInbounds()
	}
}

func (a accountChanges) applyLive() bool {
	// Same order as ResetClientTraffic. Re-read only after the policy commits.
	lock.Lock()
	defer lock.Unlock()
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	var api xray.XrayAPI
	if api.Init(currentCore().GetAPIPort()) != nil {
		return false
	}
	defer api.Close()
	return a.syncClients(&api)
}

func (a accountChanges) syncClients(api *xray.XrayAPI) bool {
	wanted := make(map[string]AccountClient, len(a.live))
	var ids, trafficIDs []int
	for _, c := range a.live {
		wanted[c.Email] = c
		ids = append(ids, c.InboundID)
		trafficIDs = append(trafficIDs, c.TrafficID)
	}
	var inbounds []model.Inbound
	db := database.GetDB()
	if db.Preload("ClientStats", "id IN ?", trafficIDs).Where("id IN ? AND enable = ?", ids, true).Find(&inbounds).Error != nil {
		return false
	}
	ok := true
	for _, in := range inbounds {
		if !protectLastClient(db, api, &in, true) {
			ok = false
			continue
		}
		var settings struct{ Clients []model.Client }
		if json.Unmarshal([]byte(in.Settings), &settings) != nil {
			return false
		}
		stats := make(map[string]xray.ClientTraffic, len(in.ClientStats))
		for _, st := range in.ClientStats {
			stats[st.Email] = st
		}
		for _, user := range settings.Clients {
			c, changed := wanted[user.Email]
			st := stats[user.Email]
			if !changed || c.InboundID != in.Id || c.Protocol != in.Protocol || st.Id != c.TrafficID || c.Held == user.Enable {
				continue
			}
			if c.Held {
				if err := api.RemoveUser(in.Tag, c.Email); err != nil && !strings.Contains(err.Error(), fmt.Sprintf("User %s not found.", c.Email)) {
					ok = false
				}
			} else if st.Enable && (st.Total <= 0 || st.Up+st.Down < st.Total) && (st.ExpiryTime <= 0 || st.ExpiryTime > time.Now().UnixMilli()) {
				if err := addLiveClient(api, &in, user); err != nil {
					ok = false
				}
			}
		}
	}
	return ok
}

func applyAccount(s *accountStore, p *model.AccountPolicy, cmd *AccountCommand, changed *accountChanges) error {
	var old []model.AccountMember
	if e := s.db.Where("account_id=?", p.ID).Find(&old).Error; e != nil {
		return e
	}
	members := map[int]model.AccountMember{}
	var ids []int
	for _, m := range old {
		members[m.TrafficID] = m
		ids = append(ids, m.TrafficID)
	}
	known := ids
	if cmd != nil && cmd.Action != "reset" {
		ids = cmd.Members
	}
	records, e := s.records(p.Owner, slices.Concat(known, ids))
	if e != nil {
		return e
	}
	count := 0
	before := *p
	for _, m := range old {
		r, found := records[m.TrafficID]
		if !found || r.InboundID != m.InboundID {
			if e := s.write().Delete(&m).Error; e != nil {
				return e
			}
			delete(members, m.TrafficID)
			continue
		}
		delta := r.AllTime - m.Previous
		if delta < 0 {
			delta = max(0, r.AllTime)
		}
		resetCounter := r.AllTime < m.Previous
		if delta > 0 || resetCounter {
			m.Used += delta
			p.Used += delta
			m.Previous = r.AllTime
		}
		if !slices.Contains(ids, m.TrafficID) {
			c, e := accountGate(s, r, &m, false)
			if e != nil {
				return e
			}
			if c {
				changed.mark(r, m.Held)
			}
			if e = s.write().Delete(&m).Error; e != nil {
				return e
			}
			delete(members, m.TrafficID)
			continue
		}
		if p.SessionLimit > 0 {
			count += accountSessions(r)
		}
		if delta > 0 || resetCounter {
			if e := s.write().Save(&m).Error; e != nil {
				return e
			}
		}
		members[m.TrafficID] = m
	}
	if cmd != nil && cmd.Action == "delete" {
		if e := s.write().Where("account_id=?", p.ID).Delete(&model.AccountEvent{}).Error; e != nil {
			return e
		}
		return s.write().Delete(p).Error
	}
	now := time.Now().UnixMilli()
	if p.SessionLimit > 0 && count > p.SessionLimit && now >= p.PauseUntil {
		p.PauseUntil = now + 60000
		if e := accountEvent(s.write(), *p, "session limit"); e != nil {
			return e
		}
	}
	if p.SessionLimit == 0 {
		p.PauseUntil = 0
	}
	if cmd != nil && cmd.Action == "reset" {
		if e := accountEvent(s.write(), *p, "quota reset"); e != nil {
			return e
		}
		p.Used = 0
	}
	denied := !p.Enabled || p.Expiry > 0 && p.Expiry <= now || p.Quota > 0 && p.Used >= p.Quota || p.PauseUntil > now
	seen := map[int]bool{}
	subscription := ""
	for _, id := range ids {
		if seen[id] {
			return errors.New("duplicate account member")
		}
		seen[id] = true
		m, exists := members[id]
		if !exists && (cmd == nil || cmd.Action != "save") {
			continue
		}
		r, found := records[id]
		if !found {
			return errors.New("unknown account member")
		}
		var client *accountUser
		if cmd != nil {
			if client, e = s.user(r); e != nil {
				return e
			}
			if !exists && (client == nil || client.Reverse != nil) {
				return errors.New("missing or unsupported client")
			}
		}
		if cmd != nil && cmd.Action == "save" && r.Protocol == model.Mieru && p.SessionLimit > 0 {
			return errors.New("Mieru does not report per-user session counts")
		}
		if client != nil && client.Reverse == nil && p.DeviceLimit > 0 {
			if client.SubID == "" || subscription != "" && client.SubID != subscription {
				return errors.New("shared device limit requires one common subscription ID")
			}
			if subscription == "" {
				var other int
				if err := s.db.Raw(`SELECT EXISTS(SELECT 1 FROM inbounds i, json_each(i.settings,'$.clients') c WHERE i.user_id<>? AND json_extract(c.value,'$.subId')=?)`, p.Owner, client.SubID).Scan(&other).Error; err != nil {
					return err
				}
				if other != 0 {
					return errors.New("shared subscription belongs to multiple administrators")
				}
			}
			subscription = client.SubID
		}
		if !exists {
			m = model.AccountMember{TrafficID: id, AccountID: p.ID, InboundID: r.InboundID, Previous: r.AllTime}
			if e = s.write().Create(&m).Error; e != nil {
				return errors.New("client already assigned or unavailable")
			}
		}
		if cmd != nil && cmd.Action == "reset" {
			m.Used = 0
		}
		block := denied || !slices.Contains(strings.Split(p.Protocols, ","), string(r.Protocol))
		previous := m.Held
		updated, e := accountGate(s, r, &m, block)
		if e != nil {
			return e
		}
		if updated {
			changed.mark(r, m.Held)
		}
		if previous != m.Held || cmd != nil {
			if e = s.write().Save(&m).Error; e != nil {
				return e
			}
			if previous != m.Held {
				event := "resumed"
				if m.Held {
					event = "paused"
				}
				if e = accountEvent(s.write(), *p, fmt.Sprintf("%s · %s #%d", event, r.Protocol, id)); e != nil {
					return e
				}
			}
		}
	}
	if cmd != nil || *p != before {
		if e := s.write().Save(p).Error; e != nil {
			return e
		}
	}
	if cmd != nil {
		return accountEvent(s.write(), *p, cmd.Action)
	}
	return nil
}
func SyncAccounts() {
	if !policyLock.TryLock() {
		return
	}
	defer policyLock.Unlock()
	for _, changed := range syncAccounts() {
		changed.apply()
	}
}

// syncAccounts returns what to tell the cores, which needs inboundWrites released first.
// All accounts share one transaction: a disk that is slow to sync is waited for once.
func syncAccounts() (done []accountChanges) {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	s := accountStore{db: database.GetDB(), users: map[int]map[string]*accountUser{}}
	var accounts []model.AccountPolicy
	if s.db.Find(&accounts).Error != nil {
		return nil
	}
	defer func() {
		if s.begun { // only after a panic
			s.db.Rollback()
		}
	}()
	for _, p := range accounts {
		var changed accountChanges
		if e := s.attempt(func() error { return applyAccount(&s, &p, nil, &changed) }); e != nil {
			logger.Warningf("Unable to apply account policy %d", p.ID)
			continue
		}
		done = append(done, changed)
	}
	if s.begun {
		s.begun = false
		if e := s.db.Commit().Error; e != nil {
			logger.Warning("Unable to save account policies, trying again:", e)
			return nil
		}
	}
	return done
}

// accountTransaction ends before accountChanges.apply, which takes inboundWrites itself.
func accountTransaction(run func(tx *gorm.DB) error) error {
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	return database.GetDB().Transaction(run)
}
func UpdateAccount(owner int, cmd AccountCommand) (string, error) {
	policyLock.Lock()
	defer policyLock.Unlock()
	if cmd.ID < 0 || owner <= 0 {
		return "", errors.New("invalid account owner")
	}
	var token string
	var changed accountChanges
	err := accountTransaction(func(tx *gorm.DB) error {
		p := model.AccountPolicy{Owner: owner}
		if cmd.ID != 0 {
			if tx.Where("owner=? AND id=?", owner, cmd.ID).First(&p).Error != nil {
				return errors.New("account not found")
			}
		} else if cmd.Action != "save" {
			return errors.New("save account first")
		}
		switch cmd.Action {
		case "rotate", "revoke":
			p.TokenHash = ""
			if cmd.Action == "rotate" {
				var key [32]byte
				rand.Read(key[:])
				token = hex.EncodeToString(key[:])
				p.TokenHash = fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
			}
			if e := tx.Save(&p).Error; e != nil {
				return e
			}
			return accountEvent(tx, p, cmd.Action)
		case "save":
			if len(cmd.Members) < 1 || len(cmd.Members) > 1000 || len(cmd.Name) > 100 || strings.TrimSpace(cmd.Name) == "" || cmd.Quota < 0 || cmd.Expiry < 0 || cmd.DeviceLimit < 0 || cmd.DeviceLimit > 1000 || cmd.SessionLimit < 0 || cmd.SessionLimit > 65535 || len(cmd.Protocols) > 600 || cmd.Protocols == "" {
				return errors.New("check account, members, protocols and limits")
			}
			p.Name = cmd.Name
			p.Enabled = cmd.Enabled
			p.Quota = cmd.Quota
			p.Expiry = cmd.Expiry
			p.Protocols = cmd.Protocols
			p.SessionLimit = cmd.SessionLimit
			p.DeviceLimit = cmd.DeviceLimit
			if p.ID == 0 {
				if e := tx.Create(&p).Error; e != nil {
					return e
				}
			}
		case "delete":
			cmd.Members = nil
		case "reset":
		default:
			return errors.New("invalid policy action")
		}
		s := accountStore{db: tx, begun: true, users: map[int]map[string]*accountUser{}}
		return applyAccount(&s, &p, &cmd, &changed)
	})
	if err != nil {
		return "", err
	}
	changed.apply()
	return token, nil
}
func accountViews(owner int, token string) ([]accountView, error) {
	db := database.GetDB()
	var list []model.AccountPolicy
	if owner > 0 {
		db = db.Where("owner=?", owner)
	} else {
		if len(token) != 64 {
			return nil, errors.New("invalid token")
		}
		db = db.Where("token_hash=?", fmt.Sprintf("%x", sha256.Sum256([]byte(token))))
	}
	if err := db.Find(&list).Error; err != nil {
		return nil, err
	}
	db = database.GetDB()
	out := []accountView{}
	s := accountStore{db: db, users: map[int]map[string]*accountUser{}}
	for _, p := range list {
		v := accountView{AccountPolicy: p, Clients: []AccountClient{}, Events: []model.AccountEvent{}}
		var members []model.AccountMember
		if e := db.Where("account_id=?", p.ID).Find(&members).Error; e != nil {
			return nil, e
		}
		var ids []int
		for _, m := range members {
			ids = append(ids, m.TrafficID)
		}
		records, e := s.records(p.Owner, ids)
		if e != nil {
			return nil, e
		}
		for _, m := range members {
			r, found := records[m.TrafficID]
			if !found || r.InboundID != m.InboundID {
				continue
			}
			c, e := s.user(r)
			if e != nil {
				return nil, e
			}
			if c == nil {
				continue
			}
			r.Held = m.Held
			r.Enabled = c.Enable
			r.Used = m.Used
			v.Clients = append(v.Clients, r)
		}
		if e := db.Where("account_id=?", p.ID).Order("id desc").Limit(100).Find(&v.Events).Error; e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, nil
}
func Accounts(owner int) ([]accountView, error) {
	if owner <= 0 {
		return nil, errors.New("invalid owner")
	}
	return accountViews(owner, "")
}
func SubscriberAccount(token string) (any, error) {
	views, e := accountViews(0, token)
	if e != nil || len(views) != 1 {
		return nil, errors.New("not found")
	}
	p := views[0]
	totals := map[model.Protocol]int64{}
	for _, c := range p.Clients {
		totals[c.Protocol] += c.Used
	}
	now := time.Now().UnixMilli()
	active := p.Enabled && (p.Expiry == 0 || p.Expiry > now) && (p.Quota == 0 || p.Quota > p.Used) && p.PauseUntil <= now
	return map[string]any{"active": active, "enabled": p.Enabled, "expiry": p.Expiry, "quota": p.Quota, "used": p.Used, "byProtocol": totals, "pauseUntil": p.PauseUntil}, nil
}

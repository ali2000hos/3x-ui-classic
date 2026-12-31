package service

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc"
)

func TestAccountPolicyLifecycle(t *testing.T) {
	if e := database.InitDB(filepath.Join(t.TempDir(), "accounts.db")); e != nil {
		t.Fatal(e)
	}
	defer database.CloseDB()
	db := database.GetDB()
	var ids []int
	for index, protocol := range []model.Protocol{model.VLESS, model.TUIC, model.VMESS} {
		name := string(protocol)
		owner := 1
		if index == 2 {
			owner = 2
		}
		settings, _ := json.Marshal(map[string]any{"clients": []model.Client{{ID: "id", Email: name, SubID: "demo" + string(rune('0'+owner)), Enable: true}}})
		in := model.Inbound{UserId: owner, Tag: name, Enable: true, Protocol: protocol, Port: 12340 + index, Settings: string(settings)}
		if e := db.Create(&in).Error; e != nil {
			t.Fatal(e)
		}
		traffic := xray.ClientTraffic{InboundId: in.Id, Email: name, Enable: true, AllTime: 200}
		if e := db.Create(&traffic).Error; e != nil {
			t.Fatal(e)
		}
		ids = append(ids, traffic.Id)
	}
	cmd := AccountCommand{Action: "save", Name: "group", Enabled: true, Quota: 100, DeviceLimit: 2, Protocols: "vless,tuic", Members: ids}
	if _, e := UpdateAccount(1, cmd); e == nil {
		t.Fatal("cross-owner binding")
	}
	cmd.Members = ids[:2]
	if _, e := UpdateAccount(1, cmd); e != nil {
		t.Fatal(e)
	}
	view := func() accountView {
		v, e := Accounts(1)
		if e != nil || len(v) != 1 || len(v[0].Clients) != 2 {
			t.Fatal(v, e)
		}
		return v[0]
	}
	p := view()
	cmd.ID = p.ID
	if n, e := deviceLimit(db, "demo1"); e != nil || n != 2 {
		t.Fatal(n, e)
	}
	extras := ClientExtrasService{}
	for _, id := range []string{"device-a", "device-b"} {
		if v, e := extras.CheckDevice("demo1", DeviceRequest{ID: id}); e != nil || v != DeviceAllowed {
			t.Fatal(v, e)
		}
	}
	cmd.DeviceLimit = 1
	if _, e := UpdateAccount(1, cmd); e != nil {
		t.Fatal(e)
	}
	if v, e := extras.CheckDevice("demo1", DeviceRequest{ID: "device-a"}); e != nil || v != DeviceOverLimit {
		t.Fatal(v, e)
	}
	cmd.DeviceLimit = 2
	if _, e := UpdateAccount(2, cmd); e == nil {
		t.Fatal("cross-owner edit")
	}
	if _, e := UpdateAccount(1, AccountCommand{Action: "save", Name: "second", Members: ids[:1], Protocols: "vless"}); e == nil {
		t.Fatal("double assignment")
	}
	if e := db.Model(&xray.ClientTraffic{}).Where("id IN ?", ids[:2]).Update("all_time", 250).Error; e != nil {
		t.Fatal(e)
	}
	SyncAccounts()
	SyncAccounts()
	p = view()
	if p.Used != 100 || !p.Clients[0].Held || p.Clients[1].Enabled {
		t.Fatal("quota", p)
	}
	token, e := UpdateAccount(1, AccountCommand{ID: p.ID, Action: "rotate"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = SubscriberAccount(token); e != nil {
		t.Fatal(e)
	}
	if _, e = UpdateAccount(1, AccountCommand{ID: p.ID, Action: "revoke"}); e != nil {
		t.Fatal(e)
	}
	if _, e = SubscriberAccount(token); e == nil {
		t.Fatal("stale token")
	}
	if _, e = UpdateAccount(1, AccountCommand{ID: p.ID, Action: "reset"}); e != nil {
		t.Fatal(e)
	}
	if p = view(); p.Used != 0 || !p.Clients[0].Enabled || !p.Clients[1].Enabled {
		t.Fatal("reset", p)
	}
	cmd.Protocols = "vless"
	if _, e = UpdateAccount(1, cmd); e != nil {
		t.Fatal(e)
	}
	for _, c := range view().Clients {
		if c.Enabled != (c.Protocol == model.VLESS) {
			t.Fatal(c)
		}
	}
	cmd.Expiry = time.Now().Add(-time.Hour).UnixMilli()
	if _, e = UpdateAccount(1, cmd); e != nil {
		t.Fatal(e)
	}
	for _, c := range view().Clients {
		if c.Enabled {
			t.Fatal(c)
		}
	}
	if _, e = UpdateAccount(1, AccountCommand{ID: p.ID, Action: "delete"}); e != nil {
		t.Fatal(e)
	}
	store := accountStore{db: db, users: map[int]map[string]*accountUser{}}
	records, e := store.records(1, ids[:2])
	if e != nil || len(records) != 2 {
		t.Fatal(records, e)
	}
	for _, r := range records {
		if u, e := store.user(r); e != nil || u == nil || !u.Enable {
			t.Fatal("not restored")
		}
	}
}

type accountHandler struct {
	command.HandlerServiceClient
	calls []string
}

func (h *accountHandler) AlterInbound(_ context.Context, req *command.AlterInboundRequest, _ ...grpc.CallOption) (*command.AlterInboundResponse, error) {
	op, err := req.Operation.GetInstance()
	if err != nil {
		return nil, err
	}
	switch u := op.(type) {
	case *command.RemoveUserOperation:
		// the ids of exits stay known for the whole process, also those of other tests
		if _, exit := destination.Split(u.Email); exit == "" {
			h.calls = append(h.calls, req.Tag+" remove "+u.Email)
		}
	case *command.AddUserOperation:
		h.calls = append(h.calls, req.Tag+" add "+u.User.Email)
	}
	return &command.AlterInboundResponse{}, nil
}

func TestAccountLiveGate(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "live.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	in := model.Inbound{UserId: 1, Tag: "shared", Protocol: model.VLESS, Port: 12341, Enable: true}
	users := []model.Client{{ID: "00000000-0000-4000-8000-000000000001", Email: "limited"}, {Email: "sibling", Enable: true}}
	save := func() {
		raw, _ := json.Marshal(map[string]any{"clients": users})
		in.Settings = string(raw)
		if e := db.Save(&in).Error; e != nil {
			t.Fatal(e)
		}
	}
	save()
	stat := xray.ClientTraffic{InboundId: in.Id, Email: "limited", Enable: true}
	if e := db.Create(&stat).Error; e != nil {
		t.Fatal(e)
	}
	h := &accountHandler{}
	var handler command.HandlerServiceClient = h
	api := &xray.XrayAPI{HandlerServiceClient: &handler}
	a := accountChanges{live: []AccountClient{{InboundID: in.Id, TrafficID: stat.Id, Email: stat.Email, Protocol: in.Protocol, Held: true}}}
	if !a.syncClients(api) || len(h.calls) != 1 || h.calls[0] != "shared remove limited" {
		t.Fatal(h.calls)
	}
	users[0].Enable = true
	save()
	if !a.syncClients(api) || len(h.calls) != 1 {
		t.Fatal("applied stale hold", h.calls)
	}
	a.live[0].Held = false
	if !a.syncClients(api) || len(h.calls) != 2 || h.calls[1] != "shared add limited" {
		t.Fatal(h.calls)
	}
	stat.Total, stat.Up = 100, 100
	if e := db.Save(&stat).Error; e != nil {
		t.Fatal(e)
	}
	if !a.syncClients(api) || len(h.calls) != 2 {
		t.Fatal("bypassed client quota", h.calls)
	}
	in.Protocol = model.Shadowsocks
	in.Settings = `{"method":"2022-blake3-aes-128-gcm","clients":[{"email":"limited","enable":false}]}`
	if err := db.Save(&in).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.AccountMember{TrafficID: stat.Id, InboundID: in.Id, Held: true}).Error; err != nil {
		t.Fatal(err)
	}
	if changed, err := (&InboundService{}).reenableUsedUp(db, "email = ?", stat.Email); err != nil || changed {
		t.Fatal("individual reset bypassed account hold", changed, err)
	}
	a.live[0].Protocol, a.live[0].Held = model.Shadowsocks, true
	if !a.syncClients(api) || len(h.calls) != 4 || h.calls[2] != "shared add /locked" || h.calls[3] != "shared remove limited" {
		t.Fatal("must retain the locked user on an empty 2022 inbound", h.calls)
	}
}

// sharedAccount puts two of three VLESS clients of one inbound in an account with quota 100.
func sharedAccount(t *testing.T) (account int, ids []int, save func(...model.Client)) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "shared.db")); err != nil {
		t.Fatal(err)
	}
	old := p
	p = nil
	t.Cleanup(func() { database.CloseDB(); p = old })
	db := database.GetDB()
	in := model.Inbound{Id: 1, UserId: 1, Tag: "one", Enable: true, Protocol: model.VLESS, Port: 12342}
	save = func(clients ...model.Client) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"clients": clients})
		in.Settings = string(raw)
		if e := db.Save(&in).Error; e != nil {
			t.Fatal(e)
		}
	}
	save(sharedClient("a"), sharedClient("b"), sharedClient("c"))
	for _, email := range []string{"a", "b", "c"} {
		row := xray.ClientTraffic{InboundId: 1, Email: email, Enable: true}
		if e := db.Create(&row).Error; e != nil {
			t.Fatal(e)
		}
		ids = append(ids, row.Id)
	}
	if _, e := UpdateAccount(1, AccountCommand{Action: "save", Name: "group", Enabled: true, Quota: 100, Protocols: "vless", Members: ids[:2]}); e != nil {
		t.Fatal(e)
	}
	views, e := Accounts(1)
	if e != nil || len(views) != 1 {
		t.Fatal(views, e)
	}
	return views[0].ID, ids, save
}

func sharedClient(email string) model.Client {
	return model.Client{ID: "id-" + email, Email: email, Enable: true}
}

// served lists the clients that the generated config of the inbound has.
func served(t *testing.T) string {
	t.Helper()
	var in model.Inbound
	if e := database.GetDB().First(&in, 1).Error; e != nil {
		t.Fatal(e)
	}
	live, e := (&InboundService{}).buildRuntimeInboundForAPI(database.GetDB(), &in)
	if e != nil {
		t.Fatal(e)
	}
	clients, _ := (&InboundService{}).GetClients(live)
	names := ""
	for _, c := range clients {
		names += c.Email
	}
	return names
}

func use(t *testing.T, id int, bytes int64) {
	t.Helper()
	if e := database.GetDB().Model(&xray.ClientTraffic{}).Where("id=?", id).Update("all_time", bytes).Error; e != nil {
		t.Fatal(e)
	}
}

func TestAccountWithReverseMember(t *testing.T) {
	account, ids, save := sharedAccount(t)
	tunnel := sharedClient("a")
	tunnel.Reverse = &model.ClientReverse{Tag: "r"}
	save(tunnel, sharedClient("b"), sharedClient("c"))
	use(t, ids[1], 100)
	SyncAccounts()
	if got := served(t); got != "ac" {
		t.Fatal("the other member must be paused and the tunnel kept:", got)
	}
	views, _ := Accounts(1)
	if views[0].Used != 100 || len(views[0].Clients) != 2 {
		t.Fatal(views)
	}
	if _, e := UpdateAccount(1, AccountCommand{ID: account, Action: "reset"}); e != nil || served(t) != "abc" {
		t.Fatal("reset", e, served(t))
	}
	if _, e := UpdateAccount(1, AccountCommand{Action: "save", Name: "new", Protocols: "vless", Members: ids[:1]}); e == nil {
		t.Fatal("a tunnel must not join an account")
	}

	// paused first and a tunnel afterwards: it still gets its access back
	save(sharedClient("a"), sharedClient("b"), sharedClient("c"))
	use(t, ids[1], 200)
	SyncAccounts()
	if got := served(t); got != "c" {
		t.Fatal("not paused:", got)
	}
	tunnel.Enable = false
	paused := sharedClient("b")
	paused.Enable = false
	save(tunnel, paused, sharedClient("c"))
	if _, e := UpdateAccount(1, AccountCommand{ID: account, Action: "reset"}); e != nil || served(t) != "abc" {
		t.Fatal("reset", e, served(t))
	}

	// a member that has statistics but is no longer in the settings
	save(sharedClient("b"), sharedClient("c"))
	use(t, ids[1], 300)
	SyncAccounts()
	if got := served(t); got != "c" {
		t.Fatal("not paused:", got)
	}
	if _, e := UpdateAccount(1, AccountCommand{ID: account, Action: "delete"}); e != nil || served(t) != "bc" {
		t.Fatal("delete", e, served(t))
	}
}

func TestEditOfPausedAccountMember(t *testing.T) {
	account, ids, _ := sharedAccount(t)
	p = xray.NewProcess(&xray.Config{}) // never started: live API calls just fail
	use(t, ids[0], 100)
	SyncAccounts()
	edit := func(email string, enable bool) {
		t.Helper()
		c := sharedClient(email)
		c.Comment, c.Enable = "edited", enable
		raw, _ := json.Marshal(map[string]any{"clients": []model.Client{c}})
		if _, e := (&InboundService{}).UpdateInboundClient(&model.Inbound{Id: 1, Settings: string(raw)}, c.ID); e != nil {
			t.Fatal(e)
		}
	}
	edit("a", false)
	edit("c", false)
	if got := served(t); got != "" {
		t.Fatal("paused or disabled, but served:", got)
	}
	if _, e := UpdateAccount(1, AccountCommand{ID: account, Action: "reset"}); e != nil || served(t) != "ab" {
		t.Fatal("both members and not the disabled client must be back:", e, served(t))
	}
	edit("b", false) // not paused any more: this is the admin's own choice
	SyncAccounts()
	if got := served(t); got != "a" {
		t.Fatal(got)
	}
}

// The member's own date passed while the account was paused, and the admin extended both.
func TestResumedMemberWithExtendedExpiry(t *testing.T) {
	account, ids, _ := sharedAccount(t)
	use(t, ids[0], 100)
	database.GetDB().Model(xray.ClientTraffic{}).Where("id = ?", ids[0]).Update("expiry_time", 1)
	s := &InboundService{}
	SyncAccounts()
	if _, _, e := s.AddTraffic(nil, nil); e != nil {
		t.Fatal(e)
	}
	c := sharedClient("a")
	c.Enable, c.ExpiryTime = false, time.Now().Add(time.Hour).UnixMilli()
	raw, _ := json.Marshal(map[string]any{"clients": []model.Client{c}})
	if _, e := s.UpdateInboundClient(&model.Inbound{Id: 1, Settings: string(raw)}, c.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := UpdateAccount(1, AccountCommand{ID: account, Action: "reset"}); e != nil {
		t.Fatal(e)
	}
	if row := trafficOf("a"); !row.Enable {
		t.Fatal("shown enabled but refused by the core")
	}
}

func TestAccountLocks(t *testing.T) {
	account, _, _ := sharedAccount(t)
	finishes := func(run func(), wait time.Duration) (chan struct{}, bool) {
		done := make(chan struct{})
		go func() { run(); close(done) }()
		select {
		case <-done:
			return done, true
		case <-time.After(wait):
			return done, false
		}
	}
	// both write into the settings, which every other writer saves as a whole
	for _, run := range []func(){
		SyncAccounts,
		func() { UpdateAccount(1, AccountCommand{ID: account, Action: "reset"}) },
	} {
		inboundWrites.Lock()
		done, early := finishes(run, 200*time.Millisecond)
		inboundWrites.Unlock()
		if early {
			t.Fatal("did not wait for another writer of the settings")
		}
		<-done
	}
	// with nothing to change the periodic pass must not wait for the database's write lock
	tx := database.GetDB().Begin()
	done, idle := finishes(SyncAccounts, 5*time.Second)
	tx.Rollback()
	if !idle {
		t.Fatal("an idle pass took the write lock")
	}
	<-done
}

func TestBrokenAccountDoesNotStopTheOthers(t *testing.T) {
	_, ids, _ := sharedAccount(t)
	if _, e := UpdateAccount(1, AccountCommand{Action: "save", Name: "second", Enabled: true, Quota: 100, Protocols: "vless", Members: ids[2:]}); e != nil {
		t.Fatal(e)
	}
	db := database.GetDB()
	for _, c := range []struct {
		broken, bytes int
		served        string
	}{{1, 100, "ab"}, {2, 200, "c"}} { // before and after the first change of the pass
		if e := db.Exec("CREATE TRIGGER broken BEFORE UPDATE ON account_policies WHEN OLD.id=" + strconv.Itoa(c.broken) + " BEGIN SELECT RAISE(ABORT, 'broken'); END").Error; e != nil {
			t.Fatal(e)
		}
		for _, id := range ids {
			use(t, id, int64(c.bytes))
		}
		SyncAccounts()
		if got := served(t); got != c.served {
			t.Fatal("account", c.broken, "is broken, served:", got)
		}
		db.Exec("DROP TRIGGER broken")
		SyncAccounts()
		if got := served(t); got != "" {
			t.Fatal("the pause was not made up for:", got)
		}
		for id := 1; id <= 2; id++ {
			if _, e := UpdateAccount(1, AccountCommand{ID: id, Action: "reset"}); e != nil {
				t.Fatal(e)
			}
		}
	}
	views, e := Accounts(1)
	if e != nil || views[0].Used != 0 || served(t) != "abc" {
		t.Fatal(views, e, served(t))
	}
}

package coremgr

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const windLoginPath = "/usr/local/libexec/3x-ui/windscribe-login"

func WindscribeLoginAvailable() bool {
	if runtime.GOOS != "linux" || len(os.Getenv("XUI_WINDSCRIBE_LOGIN_SHA256")) != 64 {
		return false
	}
	info, err := os.Lstat(windLoginPath)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0022 == 0 && info.Mode().Perm()&0111 != 0
}

type windResponse struct {
	windInventory
	Session                                      string
	Used                                         *uint64 `json:"traffic_used"`
	Limit                                        *uint64 `json:"traffic_max"`
	Step, Username, Password, Captcha, Challenge string
	Premium                                      bool
	Servers                                      []string
}

var errWindSessionVersion = errors.New("install WSNet " + windSessionVersion + " on the Windscribe card for saved sessions")
var errWindHelper = errors.New("repair WSNet on the Windscribe card")
var errWindLogin = errors.New("Windscribe sign-in unavailable or rejected. Check your account and the WSNet helper")

func windManualValid() bool {
	if !WindscribeLoginAvailable() {
		return false
	}
	sum, err := digest(windLoginPath)
	return err == nil && sum == os.Getenv("XUI_WINDSCRIBE_LOGIN_SHA256")
}

func (m *Manager) runWindLogin(ctx context.Context, input []byte) (windResponse, error) {
	var result windResponse
	selected, err := m.wsSelection()
	if err != nil {
		return result, errWindHelper
	}
	if len(input) > 0 {
		var req struct{ WireGuard, Keep, Session string }
		if json.Unmarshal(input, &req) != nil {
			return result, errWindLogin
		}
		if selected.Active != windSessionVersion && (req.Keep != "" || req.Session != "") {
			return result, errWindSessionVersion
		}
		if req.WireGuard != "" && selected.Active != windWGVersion && selected.Active != windSessionVersion {
			return result, errWindLogin
		}
	}
	managed := ""
	if selected.Active != "" {
		r, ok := wsRelease(selected.Active)
		if !ok {
			return result, errWindLogin
		}
		managed = m.bin("wsnet", r.Version)
		if !wsValid(managed, r, true) {
			m.markWSInvalid(r.Version)
			return result, errWindHelper
		}
	} else if !windManualValid() {
		return result, errWindLogin
	}
	dir, err := m.workspace("wsnet-login-")
	if err != nil {
		return result, errWindHelper
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if managed != "" {
		cmd = wsCommand(ctx, managed)
	} else {
		cmd = exec.CommandContext(ctx, windLoginPath)
	}
	isolate(cmd)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "LANG=C"}
	cmd.Stdin = bytes.NewReader(append(input, '\n'))
	// Neither stdout (service credentials) nor stderr may reach a log.
	var output bytes.Buffer
	cmd.Stdout = &output
	if cmd.Start() != nil {
		return result, errWindHelper
	}
	if cmd.Wait() != nil || output.Len() > 4<<20 || json.Unmarshal(output.Bytes(), &result) != nil {
		return windResponse{}, errWindLogin
	}
	return result, nil
}

func (m *Manager) WindscribeSignIn(ctx context.Context, owner [32]byte, a ProviderLogin, i Instance, action, relay string, client *http.Client) (string, error) {
	return m.windSignIn(ctx, owner, a, i, action, relay, client, m.runWindLogin)
}

func (m *Manager) windSignIn(ctx context.Context, owner [32]byte, a ProviderLogin, i Instance, action, relay string, client *http.Client, run func(context.Context, []byte) (windResponse, error)) (string, error) {
	wg := i.Options["method"] == "wireguard"
	if i.Kind != VPN || i.Options["provider"] != "windscribe" || !wg && i.Options["method"] != "openvpn" || i.Options["extra"] != "" || i.Options["profile"] != "" || owner == ([32]byte{}) {
		return "", errWindLogin
	}
	s := &m.windLogin
	if !s.TryLock() {
		return "", errors.New("Windscribe sign-in in progress")
	}
	defer s.Unlock()
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return "", errWindLogin
	}
	if (a.KeepSession || a.SyncHours != 0) && (!wg || a.ID != "" || !a.KeepSession || !ValidSyncHours(a.SyncHours)) {
		return "", errWindLogin
	}
	credentials := a.Email != "" && len(a.Email) <= 254 && a.Password != "" && len(a.Password) <= 1024 && len(a.Code) <= 16 && len(a.Answer) <= 128 && !strings.ContainsAny(a.Email+a.Code+a.Answer, "\r\n\x00")
	if action == "windscribeLogin" && a.ID == "" && a.Answer == "" && !a.Cancel && credentials {
		if err := s.restart(owner); err != nil {
			return "", err
		}
	}
	f := s.current
	if f != nil && (owner != f.owner || a.ID != f.id || f.method != i.Options["method"] || wg && f.base != i.Name) || f == nil && (a.ID != "" || a.Cancel) {
		return "", errWindLogin
	}
	switch action {
	case "providerRelays", "providerCreate", "providerRefresh":
		if f == nil || f.step != "done" || a != (ProviderLogin{ID: f.id}) {
			return "", errWindLogin
		}
		if wg {
			result, e := m.windPlanAction(f, i, action, relay)
			if e == nil && action != "providerRelays" {
				s.clear()
			}
			return result, e
		}
		if action == "providerRefresh" {
			return "", errWindLogin
		}
		if action == "providerRelays" {
			if relay == "locations" {
				if len(f.servers) == 0 {
					return "", errWindLogin
				}
				rows, err := ListWindscribeLocations(ctx, client, f.servers)
				if err != nil {
					return "", err
				}
				data, _ := json.Marshal(rows)
				return string(data), nil
			}
			hosts, err := ListWindscribeRelays(ctx, client)
			if err != nil {
				return "", err
			}
			hosts = slices.DeleteFunc(hosts, func(h string) bool { return !slices.Contains(f.servers, h) })
			raw, _ := json.Marshal(hosts)
			return string(raw), nil
		}
		host, _, _ := strings.Cut(relay, "/")
		if !slices.Contains(f.servers, host) {
			return "", errWindLogin
		}
		if err := m.CheckProviderCreate(i); err != nil {
			return "", err
		}
		i.Options = maps.Clone(i.Options)
		i.Options["extra"] = f.profile
		next, err := ProvisionWindscribe(ctx, client, i, relay)
		if err != nil {
			return "", err
		}
		result, err := m.ConfirmedAction("create", next, true)
		if err == nil {
			s.clear()
		}
		return result, err
	case "windscribeLogin":
		if a.Cancel {
			s.clear()
			return "", nil
		}
	default:
		return "", errWindLogin
	}
	if !credentials {
		return "", errWindLogin
	}
	if f == nil {
		if a.Answer != "" {
			return "", errWindLogin
		}
		f = &providerFlow{owner: owner, id: rand.Text(), username: a.Email, method: i.Options["method"], base: i.Name, keepSession: a.KeepSession, syncHours: a.SyncHours}
		if wg {
			if e := m.startWindPlan(f, i); e != nil {
				return "", e
			}
		}
		s.remember(f)
	} else if f.username != a.Email || f.step == "done" || f.step == "need_totp" && a.Code == "" || f.step == "need_captcha" && a.Answer == "" {
		return "", errWindLogin
	}
	request := map[string]string{"username": a.Email, "password": a.Password, "code": a.Code, "challenge": f.challenge, "solution": a.Answer}
	if wg {
		if e := m.checkPlanSave(f.url, i); e != nil {
			s.clear()
			return "", e
		}
		request["wireguard"] = f.attempt
		if f.keepSession {
			request["keep"] = "yes"
		}
	}
	input, _ := json.Marshal(request)
	result, err := run(ctx, input)
	if f.keepSession && validWindSession(result.Session) {
		session := result.Session
		f.session = session
		f.stop = func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _ = windSessionCall(cleanup, run, session, true)
		}
	}
	if err == errWindSessionVersion {
		s.clear()
		return "", err
	}
	if err != nil || ctx.Err() != nil || result.Step == "done" && f.keepSession != (f.session != "") || result.Step != "done" && result.Session != "" {
		s.clear()
		return "", errWindLogin
	}
	f.step = result.Step
	view := map[string]string{"ID": f.id, "Step": f.step}
	switch f.step {
	case "need_totp":
		f.challenge = ""
	case "need_captcha":
		if result.Challenge == "" || result.Captcha == "" || len(result.Captcha) > 32768 {
			s.clear()
			return "", errWindLogin
		}
		f.challenge = result.Challenge
		view["Captcha"] = result.Captcha
	case "done":
		if wg {
			f.sessionUsed, f.sessionLimit = result.usage()
			if e := finishWindPlan(f, result); e != nil {
				s.clear()
				return "", e
			}
			break
		}
		if !result.Premium || len(result.Servers) == 0 {
			s.clear()
			return "", errors.New("Windscribe OpenVPN requires a compatible paid plan")
		}
		data, _ := json.Marshal(map[string]string{"username": result.Username, "password": result.Password})
		if _, err := providerCredentials(string(data)); err != nil || result.Password == a.Password {
			s.clear()
			return "", errWindLogin
		}
		f.profile = string(data)
		f.servers = result.Servers
		f.username, f.challenge = "", ""
	default:
		s.clear()
		return "", errWindLogin
	}
	raw, _ := json.Marshal(view)
	return string(raw), nil
}

func (r windResponse) usage() (used, limit string) {
	if r.Used != nil {
		used = strconv.FormatUint(*r.Used, 10)
	}
	if r.Limit != nil {
		limit = strconv.FormatUint(*r.Limit, 10)
	}
	return
}

func validWindSession(s string) bool {
	return len(s) > 0 && len(s) <= 4096 && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

func windSessionCall(ctx context.Context, run func(context.Context, []byte) (windResponse, error), session string, logout bool) (windResponse, error) {
	if !validWindSession(session) {
		return windResponse{}, errWindLogin
	}
	action, step := "sync", "done"
	if logout {
		action, step = "logout", "logout"
	}
	input, _ := json.Marshal(map[string]string{"action": action, "session": session})
	r, e := run(ctx, input)
	// The helper did not start. Without a bundle it never will, so do not keep the token forever.
	if wsBundle != nil && (e == errWindSessionVersion || e == errWindHelper) {
		return windResponse{}, errSessionKept
	}
	if e != nil || ctx.Err() != nil {
		return windResponse{}, errWindLogin
	}
	if r.Step == "expired" {
		return windResponse{}, errSessionExpired
	}
	if r.Step != step {
		return windResponse{}, errWindLogin
	}
	return r, nil
}

func (m *Manager) syncWindPlan(ctx context.Context, i Instance, logout bool) (string, string, error) {
	if !planMethod(i) || i.Options["provider"] != "windscribe" {
		return "", "", errWindLogin
	}
	if !m.windLogin.TryLock() {
		return "", "", errSessionKept
	}
	defer m.windLogin.Unlock()
	return syncWindSession(ctx, i, logout, m.runWindLogin)
}

func syncWindSession(ctx context.Context, i Instance, logout bool, run func(context.Context, []byte) (windResponse, error)) (string, string, error) {
	session := i.Options["planSession"]
	r, e := windSessionCall(ctx, run, session, logout)
	if e != nil || logout {
		return "", "", e
	}
	var f providerFlow
	if e = finishWindPlan(&f, r); e != nil {
		return "", "", e
	}
	i.Options["planUsed"], i.Options["planLimit"] = r.usage()
	return f.plan, session, nil
}

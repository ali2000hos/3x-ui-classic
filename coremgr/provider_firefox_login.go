package coremgr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ProviderLogin is request-only. Passwords and challenge answers never enter Instance.
type ProviderLogin struct {
	KeepSession                       bool
	SyncHours                         int
	Email, Password, ID, Answer, Code string
	Cancel                            bool
}

type providerFlow struct {
	keepSession                        bool
	syncHours                          int
	session, sessionUsed, sessionLimit string
	plan, planOwner                    string
	username, challenge                string
	attempt, url                       string
	expires                            time.Time
	servers                            []string
	owner                              [32]byte
	id, step, profile, method          string
	dir, base                          string
	client                             *http.Client
	timer                              *time.Timer
	stop                               func()
}

type providerSignIn struct {
	sync.Mutex
	current *providerFlow
}

func (s *providerSignIn) remember(f *providerFlow) {
	s.current = f
	f.timer = time.AfterFunc(5*time.Minute, func() {
		s.Lock()
		defer s.Unlock()
		if s.current == f {
			s.clear()
		}
	})
}

func (s *providerSignIn) clear() {
	if f := s.current; f != nil {
		s.current = nil
		f.timer.Stop()
		if f.stop != nil {
			f.stop()
		}
	}
}

// A reloaded page loses its sign-in ID. Let the same admin session start again.
func (s *providerSignIn) restart(owner [32]byte) error {
	if s.current != nil && s.current.owner != owner {
		return errors.New("another sign-in to this provider is pending")
	}
	s.clear()
	return nil
}

var errFirefoxLogin = errors.New("Arman sign-in failed or expired. Check your account and try again")
var armanID = regexp.MustCompile("^[a-f0-9]{24}$")
var armanAccount = regexp.MustCompile("^[a-f0-9]{12}$")

func (m *Manager) FirefoxSignIn(ctx context.Context, owner [32]byte, a ProviderLogin, i Instance, save bool) (string, error) {
	return m.firefoxLogin(ctx, owner, a, i, save, m.startArmanLogin)
}

func (m *Manager) firefoxLogin(ctx context.Context, owner [32]byte, a ProviderLogin, i Instance, save bool, launch func(context.Context) (string, *http.Client, string, func(), error)) (string, error) {
	s := &m.firefox
	s.Lock()
	defer s.Unlock()
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed || owner == ([32]byte{}) || i.Kind != "firefox" || i.Version != "v1.0.24" || i.Options["profile"] != "" || len(a.Answer) > 128 {
		return "", errFirefoxLogin
	}
	f := s.current
	if a.ID == "" {
		if save || a.Cancel || a.Answer != "" || len(a.Email) > 254 || !strings.Contains(a.Email, "@") || strings.ContainsAny(a.Email, "\r\n") || a.Password == "" || len(a.Password) > 1024 {
			return "", errFirefoxLogin
		}
		if err := s.restart(owner); err != nil {
			return "", err
		}
		lifetime, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		dir, client, base, cleanup, err := launch(lifetime)
		if err != nil {
			cancel()
			return "", err
		}
		f = &providerFlow{owner: owner, dir: dir, base: base, client: client, stop: sync.OnceFunc(func() { cancel(); cleanup() })}
		s.remember(f)
	} else if f == nil || f.owner != owner || f.id != a.ID || a.Email != "" || a.Password != "" {
		return "", errFirefoxLogin
	}
	if a.Cancel && !save {
		s.clear()
		return "", nil
	}
	if save {
		if f.profile == "" || a.Answer != "" || a.Cancel || i.Options == nil {
			return "", errFirefoxLogin
		}
		i.Options = maps.Clone(i.Options)
		i.Options["profile"] = f.profile
		result, err := m.ConfirmedAction("create", i, true)
		if err == nil {
			s.clear()
		}
		return result, err
	}
	if f.profile != "" || a.Answer != "" && !strings.HasPrefix(f.step, "need_") {
		return "", errFirefoxLogin
	}
	out, err := f.advance(ctx, a)
	if err != nil || ctx.Err() != nil {
		s.clear()
		return "", errFirefoxLogin
	}
	return out, nil
}

func (f *providerFlow) advance(ctx context.Context, a ProviderLogin) (string, error) {
	path := f.base + "/api/signin"
	method := http.MethodPost
	var payload []byte
	if f.id == "" {
		payload, _ = json.Marshal(map[string]string{"email": a.Email, "password": a.Password})
	} else {
		path += "/" + f.id
		if a.Answer == "" {
			method = http.MethodGet
		} else {
			payload, _ = json.Marshal(map[string]string{"value": a.Answer})
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(payload))
	if err != nil {
		return "", errFirefoxLogin
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return "", errFirefoxLogin
	}
	defer resp.Body.Close()
	var view struct {
		ID, Step, Captcha string
		Account           string `json:"account_id"`
	}
	if resp.StatusCode != 200 && resp.StatusCode != 202 || json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&view) != nil || !armanID.MatchString(view.ID) || f.id != "" && view.ID != f.id {
		return "", errFirefoxLogin
	}
	f.id = view.ID
	// Answer may race Arman's transition to working. Poll before asking again.
	if a.Answer != "" && view.Step == f.step {
		view.Step = "working"
	}
	f.step = view.Step
	result := map[string]string{"ID": view.ID, "Step": view.Step}
	switch view.Step {
	case "working", "need_email_code", "need_totp", "need_email_link", "need_unblock_code":
	case "need_captcha":
		if !strings.HasPrefix(view.Captcha, "data:image/png;base64,") && !strings.HasPrefix(view.Captcha, "data:image/jpeg;base64,") {
			return "", errFirefoxLogin
		}
		result["Captcha"] = view.Captcha
	case "done":
		if !armanAccount.MatchString(view.Account) {
			return "", errFirefoxLogin
		}
		file, err := os.Open(filepath.Join(f.dir, "accounts", view.Account, "credentials.json"))
		if err != nil {
			return "", errFirefoxLogin
		}
		var tokens struct {
			Refresh string `json:"refresh_token"`
		}
		err = json.NewDecoder(io.LimitReader(file, 32768)).Decode(&tokens)
		file.Close()
		f.stop()
		if err != nil {
			return "", errFirefoxLogin
		}
		raw, _ := json.Marshal(tokens)
		profile, err := firefoxCredentials(string(raw))
		if err != nil {
			return "", errFirefoxLogin
		}
		f.profile = string(profile)
	default:
		return "", errFirefoxLogin
	}
	data, _ := json.Marshal(result)
	return string(data), nil
}

package localops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"
)

type Command struct {
	Action, Token, Domain, Target string
	Policy                        Policy
	Backup                        BackupPlan
	Confirm, AcceptRisk           bool
}
type Schedule struct {
	Plan              BackupPlan
	Last, Error       string
	PlaintextAccepted bool
}
type View struct {
	Policy                             Policy
	Targets                            []Target
	Certificates                       []Certificate
	Schedule                           Schedule
	Files                              []File
	Ranges                             int
	Updated                            int64
	Revision, Problem, LastMaintenance string
	CanRollback, Managed, NeedsApply   bool
	PreviousDomains                    []string
}
type Preview struct {
	Text, Token  string
	Certificates []Certificate
}

var siteLock, backupLock sync.Mutex

func (h Host) backupPath() string { return filepath.Join(h.Root, "local", "backup.json") }
func (h Host) schedule() (Schedule, error) {
	s := Schedule{Plan: BackupPlan{Encrypted: true, IncludeCores: true, HourUTC: 2, Keep: 7}}
	e := loadJSON(h.backupPath(), &s)
	return s, e
}
func certs(p Policy) []Certificate {
	result := []Certificate{}
	for _, s := range p.Sites {
		status, _ := Cert(s.Domain)
		result = append(result, status)
	}
	return result
}
func (h Host) View(targets []Target) (View, error) {
	st, e := h.Read()
	if e != nil {
		return View{}, e
	}
	v := View{Targets: targets, Managed: runtime.GOOS == "linux" && os.Getenv("XUI_MANAGE_NGINX") == "true", Revision: revision(st), Ranges: len(st.Ranges), Updated: st.Updated, Problem: st.Problem, LastMaintenance: st.LastMaintenance, CanRollback: st.Previous != nil}
	if st.Active != nil {
		v.Policy = st.Active.Policy
		if len(v.Policy.Sites) > 0 {
			rendered, err := Render(v.Policy, targets, st.Ranges)
			onDisk, diskErr := h.loadFile()
			v.NeedsApply = err != nil || rendered != st.Active.Text || diskErr != nil || v.Managed && onDisk != st.Active.Text
		}
	}
	if st.Previous != nil {
		for _, s := range st.Previous.Policy.Sites {
			v.PreviousDomains = append(v.PreviousDomains, s.Domain)
		}
	}
	if v.Policy.Sites == nil {
		v.Policy.Sites = []Site{}
	}
	v.Certificates = certs(v.Policy)
	if v.Schedule, e = h.schedule(); e != nil {
		return View{}, e
	}
	v.Files, e = listBackups(filepath.Join(h.Root, "local", "backups"))
	return v, e
}

type Snapshot func() ([]byte, error)

func (h Host) backup(s *Schedule, now time.Time, snapshot Snapshot) (string, error) {
	if !s.Plan.Encrypted && !s.PlaintextAccepted {
		return "", errors.New("unencrypted backups expose credentials; explicit acknowledgement required")
	}
	if e := s.Plan.Validate(); e != nil {
		return "", e
	}
	db, e := snapshot()
	if e != nil {
		return "", e
	}
	return createBackup(h.Root, s.Plan, db, now)
}
func (h Host) BackupTick(now time.Time, snapshot Snapshot) error {
	if !backupLock.TryLock() {
		return nil
	}
	defer backupLock.Unlock()
	s, e := h.schedule()
	if e != nil || !s.Plan.Enabled {
		return e
	}
	now = now.UTC()
	day := now.Format(time.DateOnly)
	if now.Hour() < s.Plan.HourUTC || s.Last == day {
		return nil
	}
	_, e = h.backup(&s, now, snapshot)
	if e == nil {
		s.Last = day
		s.Error = ""
	} else {
		s.Error = e.Error()
	}
	return errors.Join(e, saveJSON(h.backupPath(), s))
}
func (h Host) BackupAction(cmd Command, snapshot Snapshot) (string, error) {
	backupLock.Lock()
	defer backupLock.Unlock()
	if !cmd.Confirm || !cmd.Backup.Encrypted && !cmd.AcceptRisk {
		return "", errors.New("confirmation and plaintext acknowledgement required")
	}
	if e := cmd.Backup.Validate(); e != nil {
		return "", e
	}
	s, e := h.schedule()
	if e != nil {
		return "", e
	}
	s.Plan = cmd.Backup
	s.PlaintextAccepted = !s.Plan.Encrypted && cmd.AcceptRisk
	if cmd.Action == "schedule" {
		s.Error = ""
		return "OK", saveJSON(h.backupPath(), s)
	}
	if cmd.Action != "backup" {
		return "", errors.New("unknown backup action")
	}
	return h.backup(&s, time.Now(), snapshot)
}
func (h Host) Sites(ctx context.Context, cmd Command, targets []Target, c *http.Client) (any, error) {
	siteLock.Lock()
	defer siteLock.Unlock()
	st, e := h.Read()
	if e != nil {
		return nil, e
	}
	if cmd.Action != "preview" && !cmd.Confirm {
		return nil, errors.New("confirmation required")
	}
	if cmd.Action == "refresh" {
		ranges, e := Refresh(ctx, c)
		if e != nil {
			return nil, e
		}
		st.Ranges = ranges
		st.Updated = time.Now().Unix()
		return len(ranges), saveJSON(h.path(), st)
	}
	if cmd.Action == "rollback" {
		if cmd.Token != revision(st) {
			return nil, errors.New("reload the current configuration before rollback")
		}
		return "OK", h.Rollback(ctx, st)
	}
	p := cmd.Policy
	for _, s := range p.Sites {
		if s.AutoRenew && !validEmail(p.Email) {
			return nil, errors.New("ACME email required for automatic renewal")
		}
	}
	text, e := Render(p, targets, st.Ranges)
	if e != nil {
		return nil, e
	}
	b, _ := json.Marshal(p)
	token := Fingerprint(revision(st) + text + string(b))
	if cmd.Action == "preview" {
		return Preview{text, token, certs(p)}, nil
	}
	if cmd.Token != token {
		return nil, errors.New("settings changed; preview again")
	}
	switch cmd.Action {
	case "issue":
		if !slices.ContainsFunc(p.Sites, func(s Site) bool { return s.Domain == cmd.Domain }) {
			return nil, errors.New("unknown site")
		}
		return "OK", h.Issue(ctx, st, cmd.Domain, p.Email, p.IPv6)
	case "apply":
		for _, s := range p.Sites {
			if cert, leaf := Cert(s.Domain); leaf == nil {
				return nil, fmt.Errorf("%s: %s", s.Domain, cert.Problem)
			}
			for _, r := range s.Routes {
				for _, t := range targets {
					if t.ID == r.Target {
						if e := verifyTarget(t, s.Domain); e != nil {
							return nil, e
						}
					}
				}
			}
		}
		return "OK", h.replace(ctx, st, &Generation{Policy: p, Ranges: st.Ranges, Text: text, Applied: time.Now().Unix()})
	default:
		return nil, errors.New("unknown site command")
	}
}

// Maintenance only renews explicitly opted-in sites and only changes the CDN
// list when the local services still render the reviewed configuration.
func (h Host) Maintenance(ctx context.Context, targets []Target, c *http.Client, now time.Time) error {
	if os.Getenv("XUI_MANAGE_NGINX") != "true" || !siteLock.TryLock() {
		return nil
	}
	defer siteLock.Unlock()
	st, e := h.Read()
	if e != nil || st.Active == nil {
		return e
	}
	day := now.UTC().Format(time.DateOnly)
	if st.LastMaintenance == day {
		return nil
	}
	p := st.Active.Policy
	// after a panel upgrade, bring the applied config up to date without asking the admin
	current, renderErr := Render(p, targets, st.Active.Ranges)
	upgraded := renderErr == nil && current != st.Active.Text && sameRoutes(current, st.Active.Text)
	if !upgraded && !p.RefreshCDN && !slices.ContainsFunc(p.Sites, func(s Site) bool { return s.AutoRenew }) {
		return nil
	}
	st.LastMaintenance = day
	if err := h.unchanged(st.Active.Text); err != nil {
		st.Problem = err.Error()
		return errors.Join(err, saveJSON(h.path(), st))
	}
	var problem error
	for _, s := range p.Sites {
		if s.AutoRenew {
			cert, _ := Cert(s.Domain)
			if cert.Problem != "" || cert.Expires < now.Add(30*24*time.Hour).Unix() {
				problem = errors.Join(problem, h.Issue(ctx, st, s.Domain, p.Email, p.IPv6))
			} else if h.probe(st.Active, s.Domain) != nil {
				// The host's Certbot timer may already have renewed files on disk.
				if err := h.unchanged(st.Active.Text); err != nil {
					problem = errors.Join(problem, err)
				} else if err := h.reload(ctx); err != nil {
					problem = errors.Join(problem, err)
				} else {
					problem = errors.Join(problem, h.probe(st.Active, s.Domain))
				}
			}
		}
	}
	st.Problem = ""
	if problem != nil {
		st.Problem = problem.Error()
	}
	// A temporary ACME failure should not prevent refreshing the edge allowlist.
	if upgraded {
		g := &Generation{Policy: p, Ranges: st.Active.Ranges, Text: current, Applied: now.Unix()}
		if next, err := h.reapply(ctx, st, g); err != nil {
			problem = errors.Join(problem, err)
			st.Problem = problem.Error()
		} else {
			st = next
		}
	}
	if p.RefreshCDN && UsesCDN(p) {
		ranges, err := Refresh(ctx, c)
		if err == nil {
			st.Ranges = ranges
			st.Updated = now.Unix()
			if !slices.Equal(st.Active.Ranges, ranges) {
				old, renderErr := Render(p, targets, st.Active.Ranges)
				if renderErr != nil || !sameRoutes(old, st.Active.Text) {
					err = errors.New("local services changed; preview and apply again")
				} else {
					var text string
					text, err = Render(p, targets, ranges)
					if err == nil {
						_, err = h.reapply(ctx, st, &Generation{Policy: p, Ranges: ranges, Text: text, Applied: now.Unix()})
						if err == nil {
							return problem
						}
					}
				}
			}
		}
		if err != nil {
			problem = errors.Join(problem, err)
			st.Problem = problem.Error()
		}
	}
	return errors.Join(problem, saveJSON(h.path(), st))
}

// reapply activates a config the admin did not edit, so the rollback point stays theirs.
func (h Host) reapply(ctx context.Context, st State, g *Generation) (State, error) {
	if e := h.activate(ctx, st, g); e != nil {
		return st, e
	}
	saved, e := h.Read()
	if e != nil {
		return st, e
	}
	saved.Previous = st.Previous
	return saved, saveJSON(h.path(), saved)
}

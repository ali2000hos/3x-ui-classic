package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/coremgr"
)

var activeCores atomic.Pointer[coremgr.Manager]

func OpenCores() error {
	m, err := coremgr.New(filepath.Join(config.GetDBFolderPath(), "cores"))
	if err != nil {
		return err
	}
	if old := activeCores.Swap(m); old != nil {
		old.Close()
	}
	m.Tick()
	return nil
}
func StopCores() {
	if m := activeCores.Swap(nil); m != nil {
		m.Close()
	}
}
func CheckCores() {
	if m := activeCores.Load(); m != nil {
		m.Tick()
	}
}
func Cores() (*coremgr.Manager, error) {
	m := activeCores.Load()
	if m == nil {
		return nil, errors.New("core manager unavailable; check local instance file and panel logs")
	}
	return m, nil
}

type CoreCommand struct {
	Action   string
	Instance coremgr.Instance
	Confirm  bool
}

func (cmd CoreCommand) Run(ctx context.Context) (string, error) {
	m, err := Cores()
	if err != nil {
		return "", err
	}
	i := cmd.Instance
	switch cmd.Action {
	case "install", "uninstall", "delete", "switch", "rollback", "apply", "removeRules":
		if !cmd.Confirm {
			return "", errors.New("confirmation required")
		}
	}
	switch cmd.Action {
	case "install", "uninstall":
		client := panelHTTPClient(5 * time.Minute)
		client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
			if len(via) > 4 || r.URL.Scheme != "https" {
				return errors.New("invalid release redirect")
			}
			return nil
		}
		return "", m.Install(ctx, i.Kind, i.Version, client, cmd.Action == "uninstall")
	case "test":
		return m.Test(ctx, i.Name)
	case "delete", "edit":
		tpl, err := (&SettingService{}).GetXrayConfigTemplate()
		if err != nil {
			return "", err
		}
		var obj struct{ Outbounds []struct{ Tag string } }
		if err = json.Unmarshal([]byte(tpl), &obj); err != nil {
			return "", err
		}
		for _, out := range obj.Outbounds {
			if out.Tag == "core-"+i.Name && (cmd.Action == "delete" || !m.IsProxy(i)) {
				return "", errors.New("remove the managed outbound from Xray and save before changing it")
			}
		}
	}
	return m.ConfirmedAction(cmd.Action, i, cmd.Confirm)
}

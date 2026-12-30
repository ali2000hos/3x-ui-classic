package service

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func checkSingTorUse(name string) error {
	var rows []model.Inbound
	if err := database.GetDB().Select("id", "settings").Where("protocol=?", model.SingBox).Find(&rows).Error; err != nil {
		return err
	}
	for _, row := range rows {
		s, _, _, err := parseSingSettings(row.Settings)
		if err != nil {
			return err
		}
		outs, _ := s.Config["outbounds"].([]any)
		for _, v := range outs {
			out, _ := v.(map[string]any)
			if out["type"] == "tor" && out["instance"] == name {
				return fmt.Errorf("remove the Tor reference from sing-box inbound %d first", row.Id)
			}
		}
	}
	return nil
}

// Bridge creates TUN, nftables and policy rules. Require the operator's host
// network namespace handle and verify this process runs in a different one.
func isolatedSingNetwork() bool {
	if runtime.GOOS != "linux" || os.Getenv("XUI_SING_BOX_ISOLATED_NETWORK") != "1" {
		return false
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return false
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(mounts), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 10 && fields[4] == "/run/x-ui-host-netns" && strings.HasPrefix(fields[3], "net:[") && fields[len(fields)-3] == "nsfs" && slices.Contains(strings.Split(fields[5], ","), "ro") {
			return fields[3] != current
		}
	}
	return false
}

func checkSingOutbound(out map[string]any) error {
	switch out["type"] {
	case "tor":
		name, _ := out["instance"].(string)
		if name == "" || len(out) != 3 {
			return errors.New("Tor accepts only an existing Core Manager instance name and tag")
		}
		m, err := Cores()
		if err != nil {
			return err
		}
		port, ready := m.SingTorPort(name)
		if !ready {
			return errors.New("start the referenced Tor instance in Core Manager first")
		}
		delete(out, "instance")
		out["type"], out["server"], out["server_port"], out["version"], out["network"] = "socks", "127.0.0.1", port, "5", "tcp"
	case "bridge":
		if out["acknowledge_network_changes"] != true || !isolatedSingNetwork() {
			return errors.New("Bridge needs explicit acceptance and a verified isolated Linux network namespace")
		}
		delete(out, "acknowledge_network_changes")
	case "selector", "urltest":
		refs, _ := out["outbounds"].([]any)
		if len(refs) == 0 {
			return errors.New("empty outbound group")
		}
		if def, ok := out["default"].(string); ok && def != "" && !slices.Contains(refs, any(def)) {
			return errors.New("selector default must be a group member")
		}
	}
	return nil
}

var singRealmID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func checkSingRealm(v any) error {
	realm, _ := v.(map[string]any)
	raw, _ := realm["server_url"].(string)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("Realm needs an HTTPS server URL without embedded credentials")
	}
	id, _ := realm["realm_id"].(string)
	if !singRealmID.MatchString(id) {
		return errors.New("invalid Realm ID")
	}
	stun, _ := realm["stun_servers"].([]any)
	if host, ok := realm["stun_servers"].(string); ok {
		stun = []any{host}
	}
	if len(stun) == 0 {
		return errors.New("Realm needs a STUN server")
	}
	for _, host := range stun {
		if text, _ := host.(string); strings.TrimSpace(text) == "" {
			return errors.New("invalid STUN server")
		}
	}
	if mapping, _ := realm["port_mapping"].(map[string]any); mapping["enabled"] == true {
		return errors.New("automatic Realm port mapping is disabled in managed mode")
	}
	return nil
}

func checkSingService(obj map[string]any) error {
	if obj["type"] == "resolved" {
		addr, _ := obj["listen"].(string)
		if runtime.GOOS != "linux" || !net.ParseIP(addr).IsLoopback() {
			return errors.New("resolved needs Linux, an unused D-Bus resolve1 name and loopback listen address")
		}
		return nil
	}
	tls, _ := obj["tls"].(map[string]any)
	if tls["enabled"] != true {
		return errors.New("service requires server TLS")
	}
	if obj["type"] == "hysteria-realm" {
		users, _ := obj["users"].([]any)
		if len(users) == 0 {
			return errors.New("Realm needs at least one user")
		}
		tokens := map[string]bool{}
		names := map[string]bool{}
		for _, item := range users {
			user, _ := item.(map[string]any)
			name, _ := user["name"].(string)
			token, _ := user["token"].(string)
			if strings.TrimSpace(name) == "" || len(strings.TrimSpace(token)) < 16 || names[name] || tokens[token] {
				return errors.New("Realm needs unique names and unique tokens of at least 16 bytes")
			}
			tokens[token] = true
			names[name] = true
		}
	}
	return nil
}

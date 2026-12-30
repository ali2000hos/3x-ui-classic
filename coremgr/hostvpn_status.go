package coremgr

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type HostVPNClient struct {
	Username, ID string
	Up, Down     int64
}
type HostVPNReport struct {
	Ready   bool
	Detail  string
	Clients []HostVPNClient
}

func (m *Manager) HostVPNStatus(name string) (HostVPNReport, error) {
	m.mu.Lock()
	i, ok := m.instances[name]
	active := ok && hostVPN(i.Kind) && m.jobs[name] != nil && m.jobs[name].alive()
	m.mu.Unlock()
	if !ok || !hostVPN(i.Kind) {
		return HostVPNReport{}, errors.New("unknown VPN instance")
	}
	if !active {
		return HostVPNReport{Detail: "Process stopped"}, nil
	}
	return readHostVPN(i, filepath.Join(m.root, "data", name)), nil
}
func hostVPNReady(i Instance, dir string) bool { return readHostVPN(i, dir).Ready }

func readHostVPN(i Instance, dir string) HostVPNReport {
	users, e := vpnUsers(i)
	if e != nil {
		return HostVPNReport{Detail: "Invalid account set"}
	}
	if i.Kind == "openvpn-server" {
		file := filepath.Join(dir, "clients.tsv")
		st, err := os.Lstat(file)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 || time.Since(st.ModTime()) > 20*time.Second {
			return HostVPNReport{Detail: "No recent OpenVPN status"}
		}
		raw, e := os.ReadFile(file)
		ca, ce := loadVPNCA(dir, false)
		if e != nil || ce != nil || !strings.HasSuffix(strings.TrimSpace(string(raw)), "\nEND") {
			return HostVPNReport{Detail: "Incomplete OpenVPN status"}
		}
		names := map[string]string{}
		for name, token := range users {
			names[ca.clientCN(name, token)] = name
		}
		return HostVPNReport{Ready: true, Detail: "Local OpenVPN status · cumulative bytes per connected client", Clients: openVPNRows(string(raw), names)}
	}
	if _, e := os.Stat(filepath.Join(dir, "ready")); e != nil {
		return HostVPNReport{Detail: "Waiting for IPsec configuration"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	raw, e := swanCall(ctx, dir, "--list-sas", "--noblock")
	if e != nil {
		return HostVPNReport{Detail: "Private strongSwan control socket unavailable"}
	}
	detail := "Local strongSwan status"
	if useIKE(i) {
		detail += " · IKEv2 CHILD_SA byte counters"
	}
	if useL2TP(i) {
		detail += " · L2TP account counters unavailable"
	}
	return HostVPNReport{Ready: true, Detail: detail, Clients: swanRows(string(raw), users)}
}

func openVPNRows(raw string, names map[string]string) []HostVPNClient {
	rows := []HostVPNClient{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 12 || f[0] != "CLIENT_LIST" || names[f[1]] == "" {
			continue
		}
		up, eu := strconv.ParseInt(f[5], 10, 64)
		down, ed := strconv.ParseInt(f[6], 10, 64)
		if eu != nil || ed != nil || up < 0 || down < 0 {
			continue
		}
		if _, err := strconv.ParseUint(f[8], 10, 64); err != nil {
			continue
		}
		if _, err := strconv.ParseUint(f[11], 10, 64); err != nil {
			continue
		}
		rows = append(rows, HostVPNClient{Username: names[f[1]], ID: f[8] + "-" + f[11], Up: up, Down: down})
	}
	return rows
}

var swanEAP = regexp.MustCompile(` EAP: '([A-Za-z0-9._-]+)'(?: \[[^]]+\])?$`)
var swanChild = regexp.MustCompile(`^  tunnel: #([0-9]+), .* INSTALLED,`)
var swanBytes = regexp.MustCompile(`^    (in|out) .*?, +([0-9]+) bytes,`)

// Only authenticated EAP identities are attributable to a user. A group PSK
// or remote address must never be treated as an L2TP subscriber identity.
func swanRows(raw string, users map[string]string) []HostVPNClient {
	rows := []HostVPNClient{}
	var row HostVPNClient
	var ike, hasUp bool
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, " ") {
			ike = strings.HasPrefix(line, "classic-ike: #") && strings.Contains(line, ", ESTABLISHED, IKEv2,")
			row = HostVPNClient{}
			continue
		}
		if !ike {
			continue
		}
		if strings.HasPrefix(line, "  remote ") {
			if m := swanEAP.FindStringSubmatch(line); m != nil && users[m[1]] != "" {
				row.Username = m[1]
			}
		}
		if m := swanChild.FindStringSubmatch(line); m != nil {
			row.ID = m[1]
			hasUp = false
		}
		if row.Username == "" || row.ID == "" {
			continue
		}
		if m := swanBytes.FindStringSubmatch(line); m != nil {
			n, e := strconv.ParseInt(m[2], 10, 64)
			if e != nil {
				continue
			}
			if m[1] == "in" {
				row.Up = n
				hasUp = true
			} else if hasUp {
				row.Down = n
				rows = append(rows, row)
				row.ID = ""
			}
		}
	}
	return rows
}

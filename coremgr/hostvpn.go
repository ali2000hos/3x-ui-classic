package coremgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const hostOpenVPN = "/usr/sbin/openvpn"
const hostSwan = "/usr/sbin/swanctl"
const hostXL = "/usr/sbin/xl2tpd"
const hostPPP = "/usr/sbin/pppd"
const hostIPTables = "/usr/sbin/iptables"

func init() {
	for _, kind := range []string{"openvpn-server", "ipsec"} {
		title, notice := "OpenVPN Server", "Linux host OpenVPN 2.7.10 · UDP (default) or TCP over IPv4 with TUN. Export new profiles when switching transport. Export an individual certificate profile after start. Changing a user token revokes old profiles."
		fields := []Field{
			{Key: "host", Label: "Server DNS name", Hint: "Use a hostname you control. The private CA is unique to this instance."},
			{Key: "pool", Label: "Private IPv4 pool", Hint: "Unused RFC1918 /24, e.g. 10.77.0.0/24"},
			{Key: "users", Label: "Users and secrets", Secret: true, Hint: "name:secret,name:secret · 16–96 characters [A-Za-z0-9._@+=-]. For OpenVPN secrets act as certificate rotation tokens. Enter - to revoke all."},
		}
		if kind == "ipsec" {
			title = "IKEv2 / L2TP over IPsec"
			notice = "Linux strongSwan 6.2.0 · port 4500 (also reserves 500). L2TP requires deprecated IKEv1 (--enable-ikev1), xl2tpd 1.3.21, pppd 2.5.5 and a host policy protecting UDP 1701. No existing IPsec daemon."
			fields = append(fields, Field{Key: "mode", Label: "VPN mode", Options: []string{"ikev2", "l2tp", "both"}}, Field{Key: "psk", Label: "L2TP IPsec group secret", Secret: true, Hint: "32–96 characters, distinct from all user passwords"})
		} else {
			fields = append(fields, Field{Key: "transport", Label: "Transport", Options: []string{"udp", "tcp"}})
		}
		Register(Driver{Kind: kind, Title: title, Notice: notice, Fields: fields, Releases: []Release{{Version: "system"}}, Validate: validateHostVPN, Proxy: func(Instance) bool { return false }, Prepare: prepareHostVPN})
	}
}
func hostVPN(kind string) bool { return kind == "openvpn-server" || kind == "ipsec" }
func useL2TP(i Instance) bool {
	return i.Kind == "ipsec" && (i.Options["mode"] == "l2tp" || i.Options["mode"] == "both")
}
func useIKE(i Instance) bool { return i.Kind == "ipsec" && i.Options["mode"] != "l2tp" }

var vpnName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,39}$`)
var vpnPassword = regexp.MustCompile(`^[a-zA-Z0-9._@+=-]{16,96}$`)
var vpnDomain = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var vpnPrivateDir = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

func vpnUsers(i Instance) (map[string]string, error) {
	users := map[string]string{}
	if i.Options["users"] == "-" {
		return users, nil
	}
	for _, item := range strings.Split(i.Options["users"], ",") {
		name, password, _ := strings.Cut(strings.TrimSpace(item), ":")
		if !vpnName.MatchString(name) || !vpnPassword.MatchString(password) || len(users) >= 250 || users[name] != "" || password == i.Options["psk"] {
			return nil, errors.New("invalid VPN user or repeated username, check credentials and size (max 250 entries)")
		}
		users[name] = password
	}
	return users, nil
}
func vpnPool(i Instance) string {
	if v := i.Options["pool"]; v != "" {
		return v
	}
	if i.Kind == "ipsec" {
		return "10.78.0.0/24"
	}
	return "10.77.0.0/24"
}
func validateHostVPN(i Instance) error {
	if !hostVPN(i.Kind) || i.Port < 1024 || i.Port > 65535 {
		return errors.New("invalid VPN type or port")
	}
	for key := range i.Options {
		if i.Kind == "openvpn-server" && key == "transport" && slices.Contains([]string{"", "tcp", "udp"}, i.Options[key]) {
			continue
		}
		if key == "host" || key == "pool" || key == "users" || i.Kind == "ipsec" && (key == "psk" || key == "mode") {
			continue
		}
		return errors.New("unknown VPN option")
	}
	if len(i.Options["host"]) > 64 || !vpnDomain.MatchString(i.Options["host"]) {
		return errors.New("use a DNS hostname up to 64 characters")
	}
	if p, e := netip.ParsePrefix(vpnPool(i)); e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() != 24 || p.Masked() != p {
		return errors.New("choose a private IPv4 /24 network")
	}
	if i.Kind == "ipsec" {
		if i.Port != 4500 || !slices.Contains([]string{"ikev2", "l2tp", "both"}, i.Options["mode"]) {
			return errors.New("IPsec requires port 4500 and a VPN mode")
		}
		if useL2TP(i) && (!vpnPassword.MatchString(i.Options["psk"]) || len(i.Options["psk"]) < 32) {
			return errors.New("L2TP requires a dedicated IPsec group secret of 32–96 characters")
		}
	}
	_, err := vpnUsers(i)
	return err
}
func vpnCharon() string {
	for _, path := range []string{"/usr/lib/ipsec/charon", "/usr/lib/strongswan/charon", "/usr/libexec/ipsec/charon", "/usr/libexec/strongswan/charon"} {
		if trustedVPNBinary(path) {
			return path
		}
	}
	return ""
}
func hostVPNInstalled(kind string) error {
	if runtime.GOOS != "linux" {
		return errors.New("Linux required")
	}
	if kind == "openvpn-server" && trustedVPNBinary(hostOpenVPN) {
		return nil
	}
	if kind == "ipsec" && trustedVPNBinary(hostSwan) && vpnCharon() != "" {
		return nil
	}
	return errors.New("install trusted system VPN binaries first")
}
func vpnVersion(path, want string) error {
	if !trustedVPNBinary(path) {
		return errors.New("missing or unsafe system VPN executable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Env = []string{"LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.CombinedOutput()
	// xl2tpd -v exits 1 even for a successful version query.
	if (err != nil && (path != hostXL || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1)) || !slices.Contains(strings.Fields(string(out)), want) {
		return fmt.Errorf("required %s version %s not found", filepath.Base(path), want)
	}
	return nil
}

// A killed charon leaves these files behind. It also refuses to start while its
// pid file names any live process, so remove a stale one here.
func charonActive(path string) bool {
	st, err := os.Lstat(path)
	if err != nil {
		return !os.IsNotExist(err)
	}
	if strings.HasSuffix(path, ".vici") {
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			conn.Close()
		}
		return !errors.Is(err, syscall.ECONNREFUSED)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !st.Mode().IsRegular() {
		return true
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	_, process, _ := strings.Cut(string(stat), " (")
	if strings.HasPrefix(process, "charon") && !strings.Contains(process, ") Z ") {
		return true
	}
	return os.Remove(path) != nil
}
func vpnPreflight(i Instance) error {
	if err := hostVPNInstalled(i.Kind); err != nil {
		return err
	}
	if err := checkVPNPorts(i); err != nil {
		return err
	}
	if i.Kind == "openvpn-server" {
		if err := vpnVersion(hostOpenVPN, "2.7.10"); err != nil {
			return err
		}
		if st, e := os.Stat("/dev/net/tun"); e != nil || st.Mode()&os.ModeCharDevice == 0 {
			return errors.New("OpenVPN requires a TUN device and NET_ADMIN")
		}
		return nil
	}
	for _, path := range []string{"/run/charon.pid", "/run/charon.vici", "/run/strongswan/charon.pid", "/run/strongswan/charon.vici"} {
		if charonActive(path) {
			return errors.New("an existing IPsec installation owns the host")
		}
	}
	if e := vpnVersion(vpnCharon(), "6.2.0"); e != nil {
		return e
	}
	if e := vpnVersion(hostSwan, "6.2.0"); e != nil {
		return e
	}
	if useL2TP(i) {
		if e := vpnVersion(hostXL, "xl2tpd-1.3.21"); e != nil {
			return e
		}
		if e := vpnVersion(hostPPP, "2.5.5"); e != nil {
			return e
		}
		ppp, err := os.OpenFile("/dev/ppp", os.O_RDWR, 0)
		if err != nil {
			return errors.New("L2TP requires access to the Linux PPP device")
		}
		ppp.Close()
		if !vpnPolicyProtected() {
			return errors.New("L2TP requires a pre-existing INPUT guard against cleartext UDP 1701")
		}
	}
	return nil
}
func vpnWrite(dir, name string, content []byte) error {
	target := filepath.Join(dir, name)
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	// Even an accidentally restored symlink must not redirect a private key.
	if st, e := os.Lstat(parent); e != nil || !st.IsDir() || st.Mode()&0077 != 0 {
		return errors.New("unsafe VPN configuration directory")
	}
	f, err := os.CreateTemp(parent, ".vpn-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(content)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), target)
}
func prepareHostVPN(i Instance, dir, _ string) (Launch, error) {
	if e := validateHostVPN(i); e != nil {
		return Launch{}, e
	}
	if !vpnPrivateDir.MatchString(dir) || len(dir) > 78 || !trustedVPNDir(dir) {
		return Launch{}, errors.New("VPN requires a short private data directory with no symlinks or spaces")
	}
	users, err := vpnUsers(i)
	if err != nil {
		return Launch{}, err
	}
	ca, e := loadVPNCA(dir, true)
	if e != nil {
		return Launch{}, e
	}
	if i.Kind == "openvpn-server" {
		if e := writeOpenVPN(i, dir, ca, users); e != nil {
			return Launch{}, e
		}
		return Launch{Args: []string{"--config", "server.conf"}, Check: func() error { return vpnPreflight(i) }}, nil
	}
	if e := writeSwan(i, dir, ca, users); e != nil {
		return Launch{}, e
	}
	return Launch{Args: []string{"hostvpn-run"}, Check: func() error { return vpnPreflight(i) }}, nil
}

func checkVPNPorts(i Instance) error {
	if i.Kind == "openvpn-server" && i.Options["transport"] == "tcp" {
		l, err := net.Listen("tcp4", ":"+strconv.Itoa(i.Port))
		if err != nil {
			return fmt.Errorf("TCP port %d unavailable", i.Port)
		}
		return l.Close()
	}
	for _, port := range instancePorts(i) {
		l, e := net.ListenPacket("udp4", ":"+strconv.Itoa(port))
		if e != nil {
			return fmt.Errorf("UDP port %d unavailable", port)
		}
		l.Close()
	}
	return nil
}
